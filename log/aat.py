#!/usr/bin/env python3
"""AAT-12 receipt core — draft-sharif-agent-audit-trail-12 (ruled D5).

Reusable emit/verify for every AAT generation file of this surface.

  - the 13 mandatory fields per record (record_id UUIDv4, timestamp RFC3339-ms,
    agent_id, principal, agent_version, session_id UUIDv4, action_type from the
    registry [tool_call/tool_response/decision/delegation/escalation/error/
    lifecycle], action_detail >= 1 field, outcome in [success/failure/timeout/
    denied/escalated], trust_level L1, parent_record_id, prev_hash, record_phase)
  - JCS canonicalization per RFC 8785 — for this corpus's value domain
    (strings + integers within ±2^53, no floats) sort_keys + compact IS JCS
  - hash law §6.1: prev_hash(N) = hex(SHA-256(JCS(record(N-1))));
    record_hash(N) = hex(SHA-256(JCS(record(N)))) — verifier-recomputed
  - generation splice §3.2: a generation's genesis record carries
    prior_generation_tail {prev_generation_id, tail_record_hash} pointing at
    the previous generation's head
  - money-moving actions (ruled D5): a pre_execution + post_execution record
    pair linked by authorization_record_id
  - generation files are APPEND-ONLY: append() adds a line, never rewrites

CLI: python -I aat.py --check [path]   # verify a generation file (default gen1)
"""
import hashlib
import json
import re
import sys
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).parent
GEN1 = HERE / "aat-gen1.jsonl"
LEGACY = HERE / "receipts.jsonl"

AGENT_ID = "urn:cq-labs:agent:authority-endpoint"
AGENT_VERSION = "0.1.0"
PRINCIPAL = {
    "principal_type": "organization",
    "principal_id": "CQ Labs",
    "authority_ref": "https://github.com/CQ-Labs/cqlabs-agent-economy",
}
SCHEMA_VERSION = "draft-sharif-agent-audit-trail-12"
TRUST_LEVEL = "L1"  # self-recorded, self-signed — declared, per §5.1
ACTION_TYPES = {"tool_call", "tool_response", "decision", "delegation", "escalation", "error", "lifecycle"}
OUTCOMES = {"success", "failure", "timeout", "denied", "escalated"}
RECORD_PHASES = {"pre_execution", "concurrent", "post_execution"}

_lock = threading.Lock()  # serializes append() across threads


def jcs(obj) -> bytes:
    """RFC 8785 canonical JSON for this corpus's value domain
    (strings + integers only — no floats, so sort_keys+compact is JCS)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def now_ms() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def new_session_id() -> str:
    return str(uuid.uuid4())


def legacy_tail(path: Path = LEGACY) -> str | None:
    """Head hash of the legacy sha256(prev|entry) chain (the splice target)."""
    head = None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            head = json.loads(line)["hash"]
    return head


def make_record(seq: int, session_id: str, action_type: str, action_detail: dict,
                outcome: str, parent_record_id: str | None, prev_hash: str | None = None,
                record_phase: str = "concurrent", prior_generation_tail: dict | None = None,
                **extra) -> dict:
    """One AAT record with the 13 mandatory fields (+ extras). Not yet hashed."""
    if action_type not in ACTION_TYPES:
        raise ValueError(f"action_type {action_type!r} outside the registry")
    if outcome not in OUTCOMES:
        raise ValueError(f"outcome {outcome!r} outside the registry")
    if record_phase not in RECORD_PHASES:
        raise ValueError(f"record_phase {record_phase!r} outside the registry")
    if not isinstance(action_detail, dict) or not action_detail:
        raise ValueError("action_detail must carry at least one field")
    rec = {
        "record_id": str(uuid.uuid4()),
        "timestamp": now_ms(),
        "agent_id": AGENT_ID,
        "principal": dict(PRINCIPAL),
        "agent_version": AGENT_VERSION,
        "session_id": session_id,
        "action_type": action_type,
        "action_detail": action_detail,
        "outcome": outcome,
        "trust_level": TRUST_LEVEL,
        "recording_mode": "self",
        "parent_record_id": parent_record_id,
        "prev_hash": prev_hash,
        "record_phase": record_phase,
        "sequence_number": seq,
        "schema_version": SCHEMA_VERSION,
    }
    if prior_generation_tail is not None:
        rec["prior_generation_tail"] = prior_generation_tail
    rec.update(extra)
    return rec


def hash_chain(records: list[dict]) -> list[dict]:
    """Apply the §6.1 hash law across a generation in place:
    prev_hash(N) = record_hash(N-1); record_hash = SHA-256(JCS(record))."""
    prev_hash = None
    for i, r in enumerate(records):
        r["prev_hash"] = prev_hash
        prev_hash = hashlib.sha256(jcs(r)).hexdigest()
        r["record_hash"] = prev_hash  # the verifier recomputes this
        records[i] = r
    return records


def last_record(path: Path) -> dict | None:
    if not path.exists():
        return None
    lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    return json.loads(lines[-1]) if lines else None


def append(path: Path, session_id: str, action_type: str, action_detail: dict,
           outcome: str, record_phase: str = "concurrent",
           prior_generation_id: str | None = None,
           prior_generation_path: Path | None = None, **extra) -> dict:
    """Append one record to a generation file (append-only). The genesis record
    of a fresh generation splices the previous generation's head via
    prior_generation_tail (§3.2): pass prior_generation_path (an AAT generation
    file) and/or prior_generation_id (its name); with neither, the tail target
    is the legacy chain root. Returns the appended record."""
    with _lock:
        prev = last_record(path)
        seq = (prev["sequence_number"] + 1) if prev else 0
        parent_id = prev["record_id"] if prev else None
        tail = None
        if prev is None:
            tail_hash = legacy_tail()
            if prior_generation_path is not None:
                prev_gen = last_record(prior_generation_path)
                if prev_gen is None:
                    raise RuntimeError(f"prior generation {prior_generation_path} is empty/missing — cannot splice")
                tail_hash = prev_gen["record_hash"]
            tail = {
                "prev_generation_id": prior_generation_id or "cqlabs-legacy-chain-20261221",
                "tail_record_hash": tail_hash,
            }
        rec = make_record(seq, session_id, action_type, action_detail, outcome,
                          parent_id, prev["record_hash"] if prev else None,
                          record_phase=record_phase, prior_generation_tail=tail, **extra)
        rec["prev_hash"] = prev["record_hash"] if prev else None
        rec["record_hash"] = hashlib.sha256(jcs(rec)).hexdigest()
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


def expected_tail_for(path: Path) -> str | None:
    """The splice target a generation's genesis must carry (§3.2): generation N
    splices generation N-1's head; generation 1 (and any file with no registered
    prior) splices the legacy chain root. BUILD-TIME target only (the parent's
    current head) — verification uses splice_valid (the historical-membership
    law), because append-only parents legitimately grow after a child's birth."""
    m = re.match(r"aat-gen(\d+)\.jsonl$", path.name)
    if m and int(m.group(1)) > 1:
        prev_path = path.parent / f"aat-gen{int(m.group(1)) - 1}.jsonl"
        if prev_path.exists():
            prev_gen = last_record(prev_path)
            if prev_gen is not None:
                return prev_gen["record_hash"]
    return legacy_tail()


def splice_valid(path: Path, tail: str | None) -> bool:
    """§3.2 verification law (historical splice): the genesis's tail_record_hash
    must be a record that existed in the prior generation at splice time.
    Append-only parents grow AFTER a child's genesis (a later suite's receipts),
    and the on-chain anchor pins the historical head — so the checkable law is
    MEMBERSHIP of the tail in the parent chain, never equality with the parent's
    moving current head."""
    if not tail:
        return False
    m = re.match(r"aat-gen(\d+)\.jsonl$", path.name)
    if m and int(m.group(1)) > 1:
        prev_path = path.parent / f"aat-gen{int(m.group(1)) - 1}.jsonl"
        if not prev_path.exists():
            return False
        return any(r.get("record_hash") == tail
                   for r in (json.loads(l) for l in prev_path.read_text(encoding="utf-8").splitlines() if l.strip()))
    return any(e.get("hash") == tail
               for e in (json.loads(l) for l in LEGACY.read_text(encoding="utf-8").splitlines() if l.strip()))


def verify_generation(path: Path, quiet: bool = False) -> bool:
    """Verify a generation file: §6.1 hash law + §3.2 splice on the genesis.
    Read-only by law — never mutates the file."""
    try:
        lines = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    except FileNotFoundError:
        if not quiet:
            print(f"AAT VERIFY FAILED — {path} does not exist")
        return False
    prev_hash = None
    head = None
    for i, e in enumerate(lines):
        stored = e.pop("record_hash")
        if i == 0:
            tail = e.get("prior_generation_tail", {}).get("tail_record_hash")
            if not splice_valid(path, tail):
                if not quiet:
                    print(f"SPLICE BROKEN: prior_generation_tail {tail} is not a record of the prior generation")
                return False
        expect = hashlib.sha256(jcs(e)).hexdigest()
        if e["prev_hash"] != prev_hash or expect != stored:
            if not quiet:
                print(f"HASH BROKEN at sequence {e['sequence_number']}: expected {expect[:16]}…")
            return False
        prev_hash = stored
        head = stored
    if not quiet:
        genesis_tail = lines[0].get("prior_generation_tail", {}).get("tail_record_hash") if lines else None
        print(f"AAT GENERATION VERIFIED — {len(lines)} records, head={head[:16]}…, "
              f"spliced from prior-generation record {str(genesis_tail)[:16]}… (historical)")
    return True


if __name__ == "__main__":
    target = Path(sys.argv[-1]) if len(sys.argv) > 2 else GEN1
    if "--check" in sys.argv:
        sys.exit(0 if verify_generation(target) else 1)
    print("usage: python -I aat.py --check [generation.jsonl]")
    sys.exit(2)
