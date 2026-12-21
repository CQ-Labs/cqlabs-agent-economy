#!/usr/bin/env python3
"""CQ Labs Trust Layer — MCP server (B2).

Exposes CQ Labs' deterministic trust capability as MCP tools any agent
framework can call today, over stdio (the standard transport for Claude
Desktop / Claude Code / MCP clients):

    verify_agent      — depth-limited deterministic law-check v0 (honesty named per verdict)
    notarize_content  — proof-of-existence anchor (INPUT to a receipt; writes nothing)
    lookup_receipts   — the public receipt chains, queryable

Truth-in-manifest law: every response names its own audit depth. The law-check
capability is a named STUB until evaluator v0.1 lands (.well-known/agent.json);
these tools never sell a stub as the full gate.

Deterministic only: no LLM, no keys, no accounts, no paid services.
The x402 paid endpoint (endpoint/, B1) is the paid tier; these MCP tools are
the discovery/free tier.

Note on endpoint/law_check.py: checked at build start (2026-12-22) it did not
exist; it landed MID-BUILD from the parallel B1 lane (still untracked in their
working tree — law_check.py, taint_gate.py, log/aat.py). This server stays
self-contained with its own inline depth-limited v0 checks, for three named
reasons: (1) this lane's gated commit cannot depend on another lane's
untracked files; (2) tier separation — the full gate suite (ERC-8004 field
presence, OFAC taint screening) is the SOLD gate at the x402 endpoint; giving
it away in the free MCP tier would undercut B1 (charter: MCP = discovery/free
tier, heavy or paid usage routes to x402); (3) determinism — a verdict that
changes based on whether a sibling file exists is not same-input-same-verdict.
Delegating verify_agent to law_check v0.1 once both builds merge is a
next-step ruling for the hub (TODO(hub): decide delegation + version pinning).

Run:  python mcp_server.py          (stdio; add to any MCP client config)
"""
import hashlib
import json
import re
import sys
import urllib.request
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

from mcp.server.fastmcp import FastMCP

HERE = Path(__file__).resolve().parent          # mcp-server/
ROOT = HERE.parent                               # repo root
LOG_DIR = ROOT / "log"
MAX_FETCH_BYTES = 2_000_000
FETCH_TIMEOUT_S = 10
MAX_MATCHES = 50

SERVER_NAME = "cq-labs-trust-layer"
# note: FastMCP reports the MCP SDK version in serverInfo.version; the server
# build version lives in the per-tool *_VERSION strings below.

VERIFY_AGENT_VERSION = "verify_agent v0 (depth-limited)"
NOTARIZE_VERSION = "notarize_content v0"
LOOKUP_VERSION = "lookup_receipts v0"

# ---------------------------------------------------------------------------
# chain-verify logic — reused from log/verify.py + log/aat_build.py by import
# when present, with byte-identical inline fallbacks (same canonical form:
# RFC 8785 JCS for this corpus's value domain — sort_keys, compact separators,
# no floats).
# ---------------------------------------------------------------------------

def _load_module(path: Path, name: str):
    try:
        import importlib.util
        if not path.is_file():
            return None
        spec = importlib.util.spec_from_file_location(name, path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        return None

_verify_mod = _load_module(LOG_DIR / "verify.py", "cqlabs_log_verify")
_aat_mod = _load_module(LOG_DIR / "aat_build.py", "cqlabs_log_aat_build")

def jcs(obj) -> bytes:
    """Canonical JSON (JCS per RFC 8785 for strings + ints) — the
    log/aat_build.py jcs() pattern; identical form inline as fallback."""
    if _aat_mod is not None and hasattr(_aat_mod, "jcs"):
        return _aat_mod.jcs(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

def canonical(e: dict) -> bytes:
    """The log/verify.py canonical() pattern for legacy-chain bodies."""
    if _verify_mod is not None and hasattr(_verify_mod, "canonical"):
        return _verify_mod.canonical(e)
    return json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def read_jsonl(path: Path):
    """Read a .jsonl file into parsed records + raw lines. Missing file -> ([], [])."""
    if not path.is_file():
        return [], []
    raw = path.read_text(encoding="utf-8").splitlines()
    recs, lines = [], []
    for ln in raw:
        if not ln.strip():
            continue
        lines.append(ln)
        try:
            recs.append(json.loads(ln))
        except json.JSONDecodeError:
            recs.append(None)  # unparseable line — named by the verifier
    return recs, lines


def verify_legacy_chain(recs) -> dict:
    """log/verify.py check() logic, per-entry, on in-memory records:
    hash(n) = sha256(prev | canonical({ts, act, artifact, note}))."""
    errors = []
    prev = "GENESIS"
    head = None
    for e in recs:
        if e is None:
            errors.append("unparseable line in legacy chain")
            prev = None
            continue
        body = {k: e.get(k) for k in ["ts", "act", "artifact", "note"]}
        expect = hashlib.sha256(prev.encode() + b"|" + canonical(body)).hexdigest() if prev else "unlinked"
        if prev is None or expect != e.get("hash") or e.get("prev") != prev:
            errors.append(f"broken link at n={e.get('n')} (expected {expect[:16]}…, got {str(e.get('hash'))[:16]}…)")
        prev = e.get("hash") or prev
        head = e.get("hash")
    return {"chain": "legacy", "verified": not errors, "entries": len(recs),
            "head": head, "errors": errors[:5]}


def verify_aat_chain(recs) -> dict:
    """log/aat_build.py check() logic, per-record, on in-memory records:
    prev_hash(N) = hex(SHA-256(JCS(record(N-1)))); genesis splices to a record
    of the legacy chain via prior_generation_tail. The splice check is
    HISTORICAL MEMBERSHIP (the tail must be a legacy record at splice time) —
    the append-only legacy chain legitimately grows afterwards, and the
    on-chain anchor pins the historical head."""
    errors = []
    prev_hash = None
    head = None
    legacy_hashes = ({e.get("hash") for e in read_jsonl(LOG_DIR / "receipts.jsonl")[0]}
                     if (LOG_DIR / "receipts.jsonl").is_file() else set())
    for i, e in enumerate(recs):
        if e is None:
            errors.append("unparseable line in AAT generation")
            prev_hash = None
            continue
        stored = e.get("record_hash")
        body = {k: v for k, v in e.items() if k != "record_hash"}
        expect = hashlib.sha256(jcs(body)).hexdigest()
        if e.get("prev_hash") != prev_hash or expect != stored:
            errors.append(f"hash broken at sequence {e.get('sequence_number')}")
        if i == 0 and legacy_hashes:
            tail = (e.get("prior_generation_tail") or {}).get("tail_record_hash")
            if tail not in legacy_hashes:
                errors.append(f"splice broken: prior_generation_tail {str(tail)[:16]}… is not a legacy-chain record")
        prev_hash = stored
        head = stored
    return {"chain": "aat-gen1", "verified": not errors and bool(recs), "entries": len(recs),
            "head": head, "errors": errors[:5]}


def both_chain_statuses() -> dict:
    legacy_recs, _ = read_jsonl(LOG_DIR / "receipts.jsonl")
    aat_recs, _ = read_jsonl(LOG_DIR / "aat-gen1.jsonl")
    out = {"chains_present": bool(legacy_recs or aat_recs)}
    if legacy_recs:
        out["legacy"] = verify_legacy_chain(legacy_recs)
    if aat_recs:
        out["aat_gen1"] = verify_aat_chain(aat_recs)
    if not legacy_recs and not aat_recs:
        out["note"] = "log/receipts.jsonl and log/aat-gen1.jsonl not found next to this server — chain status unavailable"
    return out

# ---------------------------------------------------------------------------
# deterministic checks (depth-limited v0 — honesty named, never sold as more)
# ---------------------------------------------------------------------------

try:
    from eth_utils import is_checksum_address  # optional: EIP-55 checksum depth
    HAVE_ETH_UTILS = True
except ImportError:
    HAVE_ETH_UTILS = False

EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")

NOT_CHECKED = (
    "NOT checked: on-chain identity binding (ERC-8004 or otherwise), key custody, "
    "liveness, reputation, settlement history, vocabulary law — no evaluator v0.1 "
    "exists yet; the law-check capability remains a named STUB (.well-known/agent.json)"
)


def check_registration_parses(agent_registration) -> dict:
    """Accepts an object, an http(s)/file URL to a JSON registration, or an
    inline JSON string. Deterministic fetch+parse; nothing else."""
    if isinstance(agent_registration, dict):
        return {"ok": True, "registration": agent_registration,
                "detail": "registration provided inline as an object; used as-is"}
    if isinstance(agent_registration, str):
        s = agent_registration.strip()
        if s.startswith(("http://", "https://", "file://")):
            try:
                req = urllib.request.Request(s, headers={"User-Agent": "cq-labs-trust-layer-mcp/0.1.0"})
                with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT_S) as resp:
                    data = resp.read(MAX_FETCH_BYTES + 1)
                if len(data) > MAX_FETCH_BYTES:
                    return {"ok": False, "registration": None,
                            "detail": f"registration URL fetch exceeded {MAX_FETCH_BYTES} bytes — refused (depth guard)"}
                reg = json.loads(data.decode("utf-8"))
                return {"ok": True, "registration": reg, "detail": f"fetched and parsed registration from URL ({len(data)} bytes)"}
            except (urllib.error.URLError, json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
                return {"ok": False, "registration": None, "detail": f"registration URL fetch/parse failed: {exc}"}
        try:
            reg = json.loads(s)
            if isinstance(reg, dict):
                return {"ok": True, "registration": reg, "detail": "registration provided inline as a JSON string; parsed"}
            return {"ok": False, "registration": None, "detail": "inline JSON parsed but is not an object"}
        except json.JSONDecodeError as exc:
            return {"ok": False, "registration": None, "detail": f"registration is neither a URL nor valid JSON: {exc}"}
    return {"ok": False, "registration": None,
            "detail": f"unsupported registration type {type(agent_registration).__name__} (want object, URL, or JSON string)"}


def find_principal(reg: dict) -> dict:
    """Named principal of record — the refusal law's subject. Known shapes:
    `principal` ({principal_id|name, ...}), `provider.organization` (A2A agent
    card), `organization`, `owner`. Extraction rules named in the detail."""
    p = reg.get("principal")
    if isinstance(p, dict):
        name = p.get("principal_id") or p.get("name") or p.get("id")
        if name:
            return {"named": True, "name": str(name),
                    "authority_ref": p.get("authority_ref"),
                    "detail": f"principal of record named via `principal` key: {name!r}"
                              + (f" (authority_ref present: {p['authority_ref']}; ref NOT dereferenced/verified)" if p.get("authority_ref") else "")}
    provider = reg.get("provider")
    if isinstance(provider, dict):
        org = provider.get("organization")
        if org:
            return {"named": True, "name": str(org), "authority_ref": provider.get("url"),
                    "detail": f"principal of record named via A2A `provider.organization`: {org!r}"
                              + (" (provider.url noted as authority ref; NOT dereferenced/verified)" if provider.get("url") else "")}
    for key in ("organization", "owner"):
        v = reg.get(key)
        if isinstance(v, str) and v.strip():
            return {"named": True, "name": v.strip(), "authority_ref": None,
                    "detail": f"principal of record named via `{key}` key: {v.strip()!r}"}
    return {"named": False, "name": None, "authority_ref": None,
            "detail": ("no principal of record found (looked for: `principal.principal_id`, "
                       "`provider.organization`, `organization`, `owner`) — under estate law "
                       "no service without a named principal, so no vouching verdict is issued")}


def check_payment_address(addr: str) -> dict:
    """Format-only v0: EVM address shape, + EIP-55 checksum when mixed-case
    and eth-utils is available. Named depth either way."""
    s = (addr or "").strip()
    if not EVM_ADDR_RE.match(s):
        return {"ok": False, "detail": ("not a valid EVM address format (want 0x + 40 hex chars); "
                                        "this tool v0 validates EVM addresses only — got "
                                        f"{len(s)} chars, shape "
                                        + ("non-hex or wrong length" if s.lower().startswith("0x") else "missing 0x prefix or non-EVM format"))}
    if HAVE_ETH_UTILS:
        hexpart = s[2:]
        if hexpart.islower() or hexpart.isupper():
            return {"ok": True, "detail": ("valid EVM address format; all-one-case so EIP-55 checksum "
                                           "is not encoded — checksum NOT asserted")}
        if is_checksum_address(s):
            return {"ok": True, "detail": "valid EVM address format; EIP-55 checksum valid (eth-utils)"}
        return {"ok": False, "detail": "mixed-case address fails EIP-55 checksum validation (eth-utils) — either a typo or a forged address string"}
    return {"ok": True, "detail": "valid EVM address format; EIP-55 checksum NOT validated (eth-utils unavailable in this install)"}


def find_receipt_chain_urls(reg, _depth=0, _path="registration") -> list:
    """Collect receipt-chain URLs from a registration (keys containing
    'receipt'), depth-limited walk. Deterministic; sorted for stability."""
    found = []
    if _depth > 5 or len(found) > 8:
        return found
    if isinstance(reg, dict):
        for k, v in sorted(reg.items()):
            kp = f"{_path}.{k}"
            if "receipt" in str(k).lower() and isinstance(v, str) and v.strip().startswith(("http://", "https://", "file://")):
                found.append((kp, v.strip()))
            elif isinstance(v, (dict, list)):
                found.extend(find_receipt_chain_urls(v, _depth + 1, kp))
    elif isinstance(reg, list):
        for i, v in enumerate(reg[:20]):
            found.extend(find_receipt_chain_urls(v, _depth + 1, f"{_path}[{i}]"))
    return found


def verify_remote_chain(url: str) -> dict:
    """Fetch a receipt-chain URL and verify per the estate's two chain laws:
    legacy sha256(prev|canonical) or AAT prev_hash=SHA-256(JCS(prev)). Shape
    is detected per entry. file:// allowed (local, deterministic)."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "cq-labs-trust-layer-mcp/0.1.0"})
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT_S) as resp:
            data = resp.read(MAX_FETCH_BYTES + 1)
        if len(data) > MAX_FETCH_BYTES:
            return {"ok": False, "detail": f"chain fetch exceeded {MAX_FETCH_BYTES} bytes — refused (depth guard)"}
        recs, _ = read_jsonl_str(data.decode("utf-8"))
        if not recs:
            return {"ok": False, "detail": "chain URL fetched but contains no parseable JSONL entries"}
        legacy = [e for e in recs if isinstance(e, dict) and "hash" in e and "prev" in e]
        aat = [e for e in recs if isinstance(e, dict) and "record_hash" in e]
        if legacy and not aat:
            st = verify_legacy_chain(recs)
            return {"ok": st["verified"], "detail": (f"legacy-format chain ({st['entries']} entries): "
                                                     + ("VERIFIED, head " + st["head"][:16] + "…" if st["verified"] else "BROKEN — " + "; ".join(st["errors"]))),
                    "chain_status": st}
        if aat:
            st = verify_aat_chain(recs)
            return {"ok": st["verified"], "detail": (f"AAT-format chain ({st['entries']} records): "
                                                     + ("VERIFIED, head " + st["head"][:16] + "…" if st["verified"] else "BROKEN — " + "; ".join(st["errors"]))),
                    "chain_status": st}
        return {"ok": False, "detail": "chain entries match neither estate chain format (legacy hash/prev nor AAT record_hash) — cannot verify"}
    except (urllib.error.URLError, json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        return {"ok": False, "detail": f"chain URL fetch failed: {exc}"}


def read_jsonl_str(text: str):
    recs = []
    for ln in text.splitlines():
        if not ln.strip():
            continue
        try:
            recs.append(json.loads(ln))
        except json.JSONDecodeError:
            recs.append(None)
    return recs, text.splitlines()

# ---------------------------------------------------------------------------
# MCP tools
# ---------------------------------------------------------------------------

mcp = FastMCP(
    SERVER_NAME,
    instructions=(
        "CQ Labs Trust Layer — deterministic trust tools for agent commerce. "
        "Every verdict names its own audit depth (truth-in-manifest); the law-check "
        "is depth-limited v0 until evaluator v0.1 lands. Receipts are public and "
        "chain-verifiable; refusals are published. Deterministic code only: no LLM, "
        "no keys. Heavy or paid usage routes to the x402 endpoint (B1) — these tools "
        "are the discovery/free tier."
    ),
)


@mcp.tool()
def verify_agent(agent_registration: dict | str, payment_address: str) -> str:
    """Depth-limited deterministic law-check of a counterparty agent (v0).

    Checks honestly available TODAY (each named in the verdict):
      1. registration parses (object, URL, or inline JSON)
      2. principal of record is NAMED (no named principal -> refusal: no service)
      3. payment address format (EVM shape; EIP-55 checksum when mixed-case + eth-utils)
      4. receipt-chain hash-link verification IF the registration presents a receipt URL

    NOT checked: on-chain identity binding, key custody, liveness, reputation,
    vocabulary law — no evaluator exists yet (the capability is a named STUB,
    .well-known/agent.json). Every response carries `audit_depth` naming exactly
    what was and wasn't checked.

    Args:
        agent_registration: the counterparty's registration — an object, an
            http(s)/file URL to a JSON registration (e.g. an A2A agent card), or
            an inline JSON string. If it presents a receipt-chain URL, the chain
            is fetched and hash-verified.
        payment_address: the counterparty's claimed payment address (EVM).

    Returns JSON: {verdict_class: pass|fail|refused, response: 0-100, checks: [...],
    audit_depth, principal_of_record, tool_version}. verdict_class `refused` means
    CQ Labs declines to vouch (currently: no named principal of record); `fail`
    means checks ran and produced named findings.
    """
    checks = []
    weights = {"registration_parses": 20, "principal_of_record_named": 30,
               "payment_address_format_valid": 25, "receipt_chain_verified": 25}

    # 1 — registration parses
    reg_res = check_registration_parses(agent_registration)
    checks.append({"check": "registration_parses", "status": "pass" if reg_res["ok"] else "fail",
                   "detail": reg_res["detail"], "weight": weights["registration_parses"]})
    reg = reg_res["registration"]

    # 2 — principal of record named (the refusal law)
    if reg is not None:
        pr = find_principal(reg)
        checks.append({"check": "principal_of_record_named", "status": "pass" if pr["named"] else "refused",
                       "detail": pr["detail"], "weight": weights["principal_of_record_named"]})
    else:
        pr = {"named": False, "name": None, "authority_ref": None}
        checks.append({"check": "principal_of_record_named", "status": "refused",
                       "detail": "registration unparseable — no principal identifiable; refusal law applies",
                       "weight": weights["principal_of_record_named"]})

    # 3 — payment address format
    addr_res = check_payment_address(payment_address)
    checks.append({"check": "payment_address_format_valid", "status": "pass" if addr_res["ok"] else "fail",
                   "detail": addr_res["detail"], "weight": weights["payment_address_format_valid"]})

    # 4 — receipt-chain verification (conditional: only if a receipt URL is presented)
    chain_checked = False
    if reg is not None:
        urls = find_receipt_chain_urls(reg)
        if urls:
            chain_checked = True
            key, url = urls[0]
            cres = verify_remote_chain(url)
            detail = f"chain from `{key}` ({url}): {cres['detail']}"
            if len(urls) > 1:
                detail += f"; {len(urls) - 1} additional receipt URL(s) present but not verified (first-in-sort-order chosen — deterministic)"
            checks.append({"check": "receipt_chain_verified", "status": "pass" if cres["ok"] else "fail",
                           "detail": detail, "weight": weights["receipt_chain_verified"],
                           "chain_status": cres.get("chain_status")})
    if not chain_checked:
        checks.append({"check": "receipt_chain_verified", "status": "not_applicable",
                       "detail": "no receipt-chain URL presented in the registration — chain verification not performed",
                       "weight": 0})

    # verdict assembly — deterministic rubric, weights named per check
    principal_named = any(c["check"] == "principal_of_record_named" and c["status"] == "pass" for c in checks)
    refused = not principal_named
    applicable = [c for c in checks if c["weight"] > 0]
    passed_weight = sum(c["weight"] for c in applicable if c["status"] == "pass")
    total_weight = sum(c["weight"] for c in applicable)
    any_fail = any(c["status"] == "fail" for c in applicable)
    if refused:
        verdict_class, response = "refused", 0
    elif any_fail:
        verdict_class = "fail"
        response = round(100 * passed_weight / total_weight) if total_weight else 0
    else:
        verdict_class = "pass"
        response = round(100 * passed_weight / total_weight) if total_weight else 0

    checked_names = [c["check"] for c in checks if c["status"] in ("pass", "fail")]
    addr_depth = "EVM shape + EIP-55 checksum (eth-utils)" if HAVE_ETH_UTILS else "EVM shape only (no checksum validation available)"
    chain_depth = ("receipt-chain hash-link verification ran against the presented URL"
                   if chain_checked else
                   "receipt-chain verification available but NOT run (no receipt URL presented)")
    audit_depth = (
        f"depth-limited v0 (deterministic only, no LLM): checked [{', '.join(checked_names) or 'nothing'}]; "
        f"payment-address depth: {addr_depth}; {chain_depth}. {NOT_CHECKED}. "
        f"Response score = deterministic weight rubric over CHECKED items only "
        f"({passed_weight}/{total_weight} weight passed) — it is NOT a probability of trustworthiness."
    )
    result = {
        "verdict_class": verdict_class,
        "response": response,
        "checks": checks,
        "audit_depth": audit_depth,
        "principal_of_record": pr.get("name") if principal_named else None,
        "tool_version": VERIFY_AGENT_VERSION,
        "issued_by": "CQ Labs Trust Layer (MCP)",
        "issued_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    return json.dumps(result, indent=2, ensure_ascii=False)


@mcp.tool()
def notarize_content(content_hash: str, note: str) -> str:
    """Proof-of-existence anchor for content (v0).

    Given the sha256 of some content, returns an anchor binding: the content
    hash (normalized), the CURRENT verified heads of the public CQ Labs receipt
    chains, and a UTC timestamp. This anchor is the INPUT to a future receipt —
    this tool writes NOTHING to any chain (a chain write requires a ruled path
    and PRIME's go). Proof-of-existence is established later: when a receipt
    carrying this anchor lands in the chain, the timestamp is bounded by the
    chain head included here.

    Args:
        content_hash: the sha256 hex digest of the content (with or without 0x).
        note: what the content is (carried verbatim into the anchor).

    Returns JSON anchor: {status, anchor: {content_hash, binding_digest,
    chain_heads, anchored_at, note}, honesty, tool_version}. status is
    `proof-of-existence-input` or `invalid_input` (named errors, nothing anchored).
    """
    s = content_hash.strip().lower().removeprefix("0x")
    if not re.fullmatch(r"[0-9a-f]{64}", s or ""):
        return json.dumps({
            "status": "invalid_input",
            "errors": [f"content_hash must be 64 hex chars (sha256), got {len(s)} chars"
                       + (" with non-hex characters" if s and not re.fullmatch(r"[0-9a-f]*", s) else "")],
            "honesty": "nothing was anchored — invalid input is refused, not coerced",
            "tool_version": NOTARIZE_VERSION,
        }, indent=2, ensure_ascii=False)

    chains = both_chain_statuses()
    anchored_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    anchor = {
        "content_hash": "0x" + s,
        "binding_digest": hashlib.sha256(f"cq-labs-anchor-v0|{s}|{anchored_at}|{note}".encode("utf-8")).hexdigest(),
        "chain_heads": chains,
        "anchored_at": anchored_at,
        "note": note,
    }
    result = {
        "status": "proof-of-existence-input",
        "anchor": anchor,
        "honesty": (
            "this tool WRITES NOTHING to any chain — the anchor is the INPUT to a future "
            "receipt, not a chain write (no ruled path exists yet). The included chain heads "
            "are verified at anchor time; when a receipt carrying this anchor lands, its "
            "existence is bounded by the head recorded here. The binding_digest binds "
            "(content_hash, anchored_at, note) so the anchor itself is tamper-evident in transit."
        ),
        "tool_version": NOTARIZE_VERSION,
    }
    return json.dumps(result, indent=2, ensure_ascii=False)


@mcp.tool()
def lookup_receipts(query: str) -> str:
    """Query the public CQ Labs receipt chains (v0).

    The receipt log is the estate's published record of its own machine
    transactions and refusals — hash-chained and publicly verifiable. This tool
    reads both chains from the repo this server ships in:
      - log/receipts.jsonl  (legacy chain: hash(n) = sha256(prev | canonical(entry)))
      - log/aat-gen1.jsonl  (AAT-12 generation, spliced to the legacy tail)

    Args:
        query: "all" — every receipt; or a search term matched as a
            case-insensitive substring over each record's raw JSON (covers
            record_id, record_hash, tx_hash, act names, artifacts, notes), or an
            exact sequence number `n` / `sequence_number` if the term is numeric.
            Substring requires >= 4 chars (shorter terms must match exactly) —
            the match semantics are named in the response.

    Returns JSON: {query, match_semantics, total_matches, truncated,
    matches: {legacy: [...], aat_gen1: [...]}, chain_verification_at_query_time,
    tool_version}. Both chains are re-verified at query time and the result
    names whether they held.
    """
    q = (query or "").strip()
    if not q:
        return json.dumps({"status": "invalid_input", "errors": ["query must be 'all' or a search term"],
                           "tool_version": LOOKUP_VERSION}, indent=2, ensure_ascii=False)

    legacy_recs, legacy_raw = read_jsonl(LOG_DIR / "receipts.jsonl")
    aat_recs, aat_raw = read_jsonl(LOG_DIR / "aat-gen1.jsonl")

    numeric = q.isdigit()
    substring_ok = len(q) >= 4
    if q.lower() == "all":
        sem = "all receipts"
        legacy_sel = list(zip(legacy_recs, legacy_raw))
        aat_sel = list(zip(aat_recs, aat_raw))
    else:
        # exact identity-field match takes priority (a record_id also appears in
        # CHILD records as parent_record_id — exact-first avoids that ambiguity)
        if _any_exact(legacy_recs, q) or _any_exact(aat_recs, q):
            sem = "exact identity-field match (record_id, hash, record_hash)"
            legacy_sel = [(r, w) for r, w in zip(legacy_recs, legacy_raw) if _exact_match(r, q)]
            aat_sel = [(r, w) for r, w in zip(aat_recs, aat_raw) if _exact_match(r, q)]
        else:
            if substring_ok or numeric:
                sem = ("case-insensitive substring over raw record JSON (term >= 4 chars)"
                       + (" + exact sequence-number match" if numeric else ""))
            else:
                sem = "no match: term under 4 chars with no exact identity-field hit (hash/record_hash/record_id)"
            legacy_sel = [(r, w) for r, w in zip(legacy_recs, legacy_raw) if _term_match(r, w, q)]
            aat_sel = [(r, w) for r, w in zip(aat_recs, aat_raw) if _term_match(r, w, q)]

    total = len(legacy_sel) + len(aat_sel)
    truncated = total > MAX_MATCHES
    if truncated:
        # deterministic truncation: legacy chain first (in chain order), then AAT
        legacy_cut = legacy_sel[:MAX_MATCHES]
        aat_sel = aat_sel[:MAX_MATCHES - len(legacy_cut)]
        legacy_sel = legacy_cut

    result = {
        "query": q,
        "match_semantics": sem,
        "total_matches": total,
        "truncated": truncated,
        "matches": {
            "legacy": [r for r, _ in legacy_sel if r is not None],
            "aat_gen1": [r for r, _ in aat_sel if r is not None],
        },
        "counts": {"legacy": len(legacy_sel), "aat_gen1": len(aat_sel)},
        "chain_verification_at_query_time": both_chain_statuses(),
        "honesty": ("receipts are returned as published — refusals included; chains are "
                    "re-verified at query time and the verification result is named above"),
        "tool_version": LOOKUP_VERSION,
    }
    return json.dumps(result, indent=2, ensure_ascii=False)


def _exact_match(rec, q: str) -> bool:
    if rec is None:
        return False
    ql = q.lower()
    return any(str(rec.get(k, "")).lower() == ql for k in ("record_id", "hash", "record_hash"))


def _any_exact(recs, q: str) -> bool:
    return any(_exact_match(r, q) for r in recs)


def _term_match(rec, raw, q: str) -> bool:
    ql = q.lower()
    numeric = q.isdigit()
    substring_ok = len(q) >= 4
    if rec is None:
        return False
    if numeric and (rec.get("n") == int(q) or rec.get("sequence_number") == int(q)):
        return True
    if substring_ok and isinstance(raw, str) and ql in raw.lower():
        return True
    if not substring_ok:
        for k in ("hash", "record_hash", "record_id", "act", "action_type"):
            if str(rec.get(k, "")).lower() == ql:
                return True
    return False


if __name__ == "__main__":
    mcp.run(transport="stdio")
