#!/usr/bin/env python3
"""CQ Labs law-check evaluator v0.1 — the deterministic gate suite (D1-D8).

Replaces the named STUB. Given a counterparty payload it runs deterministic
checks and returns a verdict aligned to ERC-8004 validation-response semantics
(0-100; refusal = 0 with named findings). NO LLM anywhere — every step is
hashes, set lookups, JSON parsing, and plain comparisons.

Payload (all keys optional; their absence is what the checks measure):
    {
      "agent_registration_url": "https://...",      # or:
      "registration": {...},                        # inline registration object
      "payment_addresses": ["0x...", ...],
      "principal_claim": {"name": "...", "responsibility_url": "https://..."},
      "receipt_chain_url": "https://..."            # legacy or AAT chain
    }

Checks (weights are the scored spectrum, D3):
    (a) registration        w=20  parses + carries the mandatory ERC-8004
                                  registration-file fields (presence-checked:
                                  name, description, url, version,
                                  provider.organization, provider.url)
    (b) principal_of_record w=30  principal_claim names a principal of record
                                  (name + responsibility URL); absence = typed
                                  refusal CQL_NO_PRINCIPAL
    (c) payment_taint       w=30  every payment address screened through the
                                  OFAC taint gate; a hit = typed refusal
                                  CQL_SANCTIONS_HIT
    (d) receipt_chain       w=20  any receipt-chain URL presented verifies
                                  (legacy sha256(prev|entry) law per
                                  log/verify.py, or AAT-12 chain per log/aat.py)

Verdict forms (ruled D3): refusal-class verdicts are binary (response 0/100,
verdict_class "refused"); depth-checked verdicts carry the scored 0-100
spectrum above. "not_presented" checks earn 0 and are named — the score is
never renormalized, so an empty-scope pass scores below 100 by construction
(truth-in-manifest: the number says what was actually checked).

Ruled D2 (self-jobs): a counterparty that IS us (cqlabs.co surfaces,
github.com/CQ-Labs, the CQ Labs urn, or a principal_claim naming CQ Labs) is
validated like any other but the verdict is marked self_attested: true with a
standing note that it is NOT counted toward third-party standing.

Ruled D7 (merchant boundary): this module evaluates counterparties; it never
becomes a transfer service, never takes custody, never holds plaintext keys.

Named limits (v0.1 does NOT): resolve/fetch the responsibility URL, verify
registration ownership or signatures, read the ERC-8004 identity registry
on-chain, verify receipt-chain CONTENT (hash linkage only), score reputation
or history, or call any LLM. Every verdict names this depth.
"""
import hashlib
import json
import re
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "log"))
import aat  # noqa: E402  (AAT-12 chain verification reuse)

import taint_gate  # noqa: E402

EVALUATOR_VERSION = "law-check v0.1"
NETWORK = "base-sepolia (chainId 84532)"  # ruled D1
FETCH_TIMEOUT_S = 15

# mandatory ERC-8004 registration-file fields, presence-checked (named depth)
MANDATORY_REG_FIELDS = ["name", "description", "url", "version", "provider"]
MANDATORY_PROVIDER_FIELDS = ["organization", "url"]

WEIGHTS = {
    "registration": 20,
    "principal_of_record": 30,
    "payment_taint": 30,
    "receipt_chain": 20,
}

REFUSAL_NO_PRINCIPAL = "CQL_NO_PRINCIPAL"
REFUSAL_SANCTIONS_HIT = "CQL_SANCTIONS_HIT"

SELF_HOSTS = {"agents.cqlabs.co", "cqlabs.co", "www.cqlabs.co"}
SELF_REPO_PREFIXES = ("github.com/cq-labs/", "raw.githubusercontent.com/cq-labs/")
SELF_URN_PREFIX = "urn:cq-labs:"
SELF_PRINCIPAL_NAMES = {"cq labs"}

NAMED_LIMITS = (
    "NOT checked in v0.1: ERC-8004 on-chain identity-registry reads; registration "
    "ownership/signature/liveness (fields are presence-checked only); responsibility-URL "
    "resolution; receipt-chain content beyond hash linkage; reputation or history scoring; "
    "anything model-based (no LLM anywhere)"
)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _is_self(payload: dict, registration: dict | None) -> bool:
    """Ruled D2: does this counterparty name ourselves?"""
    for url in (payload.get("agent_registration_url"), payload.get("receipt_chain_url")):
        if isinstance(url, str):
            parsed = urlparse(url.lower())
            host, path = parsed.netloc, parsed.path
            if host in SELF_HOSTS or any(f"{host}{path}".startswith(p) for p in SELF_REPO_PREFIXES):
                return True
    if isinstance(registration, dict):
        u = str(registration.get("url", "")).lower()
        if urlparse(u).netloc.lower() in SELF_HOSTS:
            return True
        prov = registration.get("provider") or {}
        if isinstance(prov, dict) and str(prov.get("organization", "")).strip().lower() in {"cq labs"}:
            return True
        if str(registration.get("name", "")).lower().startswith("cq labs"):
            return True
    claim = payload.get("principal_claim") or {}
    if isinstance(claim, dict) and str(claim.get("name", "")).strip().lower() in SELF_PRINCIPAL_NAMES:
        return True
    for key in ("agent_id", "urn"):
        if str(payload.get(key, "")).lower().startswith(SELF_URN_PREFIX):
            return True
    return False


def _fetch(url: str) -> tuple[str | None, str]:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (CQ-Labs-law-check)"})
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT_S) as resp:
            return resp.read().decode("utf-8", errors="replace"), ""
    except Exception as exc:
        return None, str(exc)


def check_registration(payload: dict) -> dict:
    """(a) registration object parses + carries the mandatory fields."""
    out = {"name": "registration", "weight": WEIGHTS["registration"]}
    inline = payload.get("registration")
    url = payload.get("agent_registration_url")
    if inline is None and not url:
        out["result"] = "not_presented"
        out["detail"] = "no registration object or agent_registration_url in payload"
        return out
    if inline is not None:
        reg, src = inline, "inline registration object"
    else:
        body, err = _fetch(url)
        if body is None:
            out["result"] = "fail"
            out["detail"] = f"agent_registration_url fetch failed: {err}"
            return out
        try:
            reg, src = json.loads(body), f"fetched {url}"
        except json.JSONDecodeError as exc:
            out["result"] = "fail"
            out["detail"] = f"registration file at {url} does not parse as JSON: {exc}"
            return out
    if not isinstance(reg, dict):
        out["result"] = "fail"
        out["detail"] = f"registration ({src}) is not a JSON object"
        return out
    missing = [f for f in MANDATORY_REG_FIELDS if f not in reg]
    prov = reg.get("provider")
    if isinstance(prov, dict):
        missing += [f"provider.{f}" for f in MANDATORY_PROVIDER_FIELDS if f not in prov]
    else:
        missing.append("provider{}")
    if missing:
        out["result"] = "fail"
        out["detail"] = f"registration ({src}) missing mandatory ERC-8004 fields: {', '.join(missing)}"
        return out
    out["result"] = "pass"
    out["detail"] = (f"registration ({src}) parses; mandatory ERC-8004 fields present "
                     f"(presence-checked: {', '.join(MANDATORY_REG_FIELDS)}, provider.organization, provider.url)")
    out["registration"] = reg
    return out


def check_principal(payload: dict) -> dict:
    """(b) principal of record — absence is a typed refusal."""
    out = {"name": "principal_of_record", "weight": WEIGHTS["principal_of_record"]}
    claim = payload.get("principal_claim")
    if not isinstance(claim, dict):
        out["result"] = "refused"
        out["refusal_code"] = REFUSAL_NO_PRINCIPAL
        out["detail"] = "no principal_claim in payload — no principal of record named"
        return out
    name = str(claim.get("name", "")).strip()
    rurl = str(claim.get("responsibility_url", "")).strip()
    if not name or not re.match(r"^https?://\S+$", rurl):
        out["result"] = "refused"
        out["refusal_code"] = REFUSAL_NO_PRINCIPAL
        out["detail"] = (f"principal_claim does not name a principal of record "
                         f"(name={name!r}, responsibility_url={rurl!r}) — both are required")
        return out
    out["result"] = "pass"
    out["detail"] = f"principal of record named: {name} (responsibility {rurl}) — URL shape checked, NOT resolved (named limit)"
    return out


def check_payment_taint(payload: dict, prefer_cache: bool = False) -> dict:
    """(c) every payment address through the OFAC taint gate."""
    out = {"name": "payment_taint", "weight": WEIGHTS["payment_taint"]}
    addrs = payload.get("payment_addresses")
    if not isinstance(addrs, list) or not addrs:
        out["result"] = "not_presented"
        out["detail"] = "no payment_addresses presented — nothing screened"
        return out
    screen = taint_gate.check_addresses([str(a) for a in addrs], prefer_cache=prefer_cache)
    out["taint"] = screen
    if screen["verdict"] == "sanctioned":
        hits = [r["match"] for r in screen["results"] if r["verdict"] == "sanctioned"]
        out["result"] = "refused"
        out["refusal_code"] = REFUSAL_SANCTIONS_HIT
        out["detail"] = f"OFAC SDN digital-currency address hit: {hits}"
        return out
    if screen["verdict"] == "unknown":
        out["result"] = "fail"
        out["detail"] = "taint screen UNAVAILABLE (list fetch failed, no cache) — addresses NOT screened; not a pass"
        return out
    out["result"] = "pass"
    source_note = screen["results"][0].get("source_note") if screen["results"] else None
    out["detail"] = f"{len(addrs)} address(es) screened against OFAC SDN digital-currency data ({source_note})"
    return out


def check_receipt_chain(payload: dict) -> dict:
    """(d) any receipt-chain URL presented verifies (legacy law, log/verify.py;
    AAT-12-shaped chains verified under the aat.py law)."""
    out = {"name": "receipt_chain", "weight": WEIGHTS["receipt_chain"]}
    url = payload.get("receipt_chain_url")
    if not url:
        out["result"] = "not_presented"
        out["detail"] = "no receipt_chain_url presented"
        return out
    body, err = _fetch(str(url))
    if body is None:
        out["result"] = "fail"
        out["detail"] = f"receipt_chain_url fetch failed: {err}"
        return out
    try:
        lines = [json.loads(l) for l in body.splitlines() if l.strip()]
    except json.JSONDecodeError as exc:
        out["result"] = "fail"
        out["detail"] = f"receipt chain does not parse as JSONL: {exc}"
        return out
    if not lines:
        out["result"] = "fail"
        out["detail"] = "receipt chain is empty"
        return out
    if all("prev_hash" in e or e.get("schema_version") == aat.SCHEMA_VERSION for e in lines):
        ok, detail = _verify_aat_lines(lines)
        law = "AAT-12 (JCS/SHA-256, prev_hash law)"
    else:
        ok, detail = _verify_legacy_lines(lines)
        law = "legacy sha256(prev|canonical(entry))"
    if not ok:
        out["result"] = "fail"
        out["detail"] = f"receipt chain ({law}) BROKEN: {detail}"
        return out
    out["result"] = "pass"
    out["detail"] = f"receipt chain verifies ({law}): {detail}"
    return out


def _verify_legacy_lines(lines: list) -> tuple[bool, str]:
    """The chain law of log/verify.py: hash(n) = sha256(prev + '|' + JCS(entry
    minus n/prev/hash)). Equivalent to verify.py's fixed-key recomputation for
    the ts/act/artifact/note schema, and lawful for entries with extra fields."""
    prev = "GENESIS"
    for e in lines:
        body = {k: v for k, v in e.items() if k not in ("hash", "n", "prev")}
        expect = hashlib.sha256(prev.encode() + b"|" + aat.jcs(body)).hexdigest()
        if expect != e.get("hash") or e.get("prev") != prev:
            return False, f"entry n={e.get('n')} hash/prev mismatch"
        prev = e["hash"]
    return True, f"{len(lines)} receipts, head={prev[:16]}…"


def _verify_aat_lines(lines: list) -> tuple[bool, str]:
    """The chain law of log/aat.py over in-memory lines (no file IO)."""
    prev_hash = None
    for i, e in enumerate(lines):
        stored = e.get("record_hash")
        if stored is None:
            return False, f"record {i} missing record_hash"
        body = {k: v for k, v in e.items() if k != "record_hash"}
        expect = hashlib.sha256(aat.jcs(body)).hexdigest()
        if e.get("prev_hash") != prev_hash or expect != stored:
            return False, f"sequence {e.get('sequence_number')} hash/prev mismatch"
        prev_hash = stored
    return True, f"{len(lines)} records, head={prev_hash[:16]}…"


def evaluate(payload: dict, prefer_cache: bool = False) -> dict:
    """The one deterministic function. Returns the ERC-8004-aligned verdict."""
    payload = payload if isinstance(payload, dict) else {}
    checks = [
        check_registration(payload),
        check_principal(payload),
        check_payment_taint(payload, prefer_cache=prefer_cache),
        check_receipt_chain(payload),
    ]
    refusals = [c for c in checks if c["result"] == "refused"]
    failures = [c for c in checks if c["result"] == "fail"]
    score = sum(c["weight"] for c in checks if c["result"] == "pass")

    self_attested = _is_self(payload, next((c.get("registration") for c in checks if c.get("registration")), None))

    if refusals:
        verdict_class = "refused"
        response = 0  # refusal class is binary (ruled D3)
    elif failures:
        verdict_class = "fail"
        response = score
    else:
        verdict_class = "pass"
        response = score

    taint_check = checks[2]
    list_version = None
    if taint_check.get("taint"):
        versions = {r.get("list_version") for r in taint_check["taint"]["results"] if r.get("list_version")}
        list_version = "; ".join(sorted(v for v in versions if v)) or None

    audit_depth = (
        f"{EVALUATOR_VERSION} audit depth: registration parse + ERC-8004 mandatory-field "
        f"PRESENCE ({', '.join(MANDATORY_REG_FIELDS)}, provider.*); principal-of-record "
        f"presence + responsibility-URL shape; payment addresses screened against OFAC SDN "
        f"digital-currency data ({list_version or 'screen not performed'}); receipt-chain "
        f"hash-linkage when presented; scored spectrum weights "
        f"(registration {WEIGHTS['registration']}/principal {WEIGHTS['principal_of_record']}/"
        f"taint {WEIGHTS['payment_taint']}/chain {WEIGHTS['receipt_chain']}); "
        f"{NAMED_LIMITS}"
    )

    verdict = {
        "response": response,
        "verdict_class": verdict_class,
        "checks": [{k: v for k, v in c.items() if k not in ("registration", "taint")} for c in checks],
        "audit_depth": audit_depth,
        "evaluator_version": EVALUATOR_VERSION,
        "network": NETWORK,
        "no_llm": True,
        "checked_at": _now(),
        "findings": [c["detail"] for c in checks if c["result"] in ("fail", "not_presented")],
        "self_attested": self_attested,
        "standing_note": (
            "self-attested (ruled D2): validated but NOT counted toward third-party standing"
            if self_attested else None
        ),
    }
    if refusals:
        verdict["refusal_code"] = refusals[0].get("refusal_code")
        verdict["findings"].insert(0, refusals[0]["detail"])
    return verdict


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description="CQ Labs law-check evaluator v0.1 (deterministic)")
    p.add_argument("--payload", required=True, help="counterparty payload as JSON, or @file.json")
    p.add_argument("--cache", action="store_true", help="screen with the cached OFAC snapshot (no network)")
    a = p.parse_args()
    raw = a.payload
    if raw.startswith("@"):
        raw = Path(raw[1:]).read_text(encoding="utf-8")
    print(json.dumps(evaluate(json.loads(raw), prefer_cache=a.cache), indent=2))
