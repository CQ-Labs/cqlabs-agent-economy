#!/usr/bin/env python3
"""Build AAT generation 3 — the receipt of the first on-chain anchor.

Session: genesis (spliced to gen2's head) -> the anchor tool_call (the
on-chain transaction embedding gen2's head) -> session close -> completeness
statement. Hash law per AAT-12 §6.1 over JCS (RFC 8785, this corpus's
value domain). Writes aat-gen3.jsonl, appends nothing to legacy files.
"""
import hashlib
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import aat
from aat import jcs, now_ms

GEN2_HEAD = "c8891bf55e5298a286bccb60079e48572174d4861e4505a887e5a0029fdf7324"
ANCHOR_TX = "8793d4e7f065772176f4f1d9187c4f9dd09ca6e8b3a9d2ca150affc9587c2e03"
ANCHOR_BLOCK = 74793414
OUT = Path(__file__).parent / "aat-gen3.jsonl"


def rec(seq, action_type, action_detail, outcome, parent, phase="concurrent", **extra):
    r = {
        "record_id": str(uuid.uuid4()),
        "timestamp": aat.now_ms(),
        "agent_id": aat.AGENT_ID,
        "principal": aat.PRINCIPAL,
        "agent_version": aat.AGENT_VERSION,
        "session_id": str(uuid.uuid4()),
        "action_type": action_type,
        "action_detail": action_detail,
        "outcome": outcome,
        "trust_level": aat.TRUST_LEVEL,
        "recording_mode": "self",
        "parent_record_id": parent,
        "prev_hash": None,
        "record_phase": phase,
        "sequence_number": seq,
        "schema_version": aat.SCHEMA_VERSION,
    }
    r.update(extra)
    return r


def main():
    sid = str(uuid.uuid4())
    g = rec(0, "lifecycle",
            {"event": "session_start",
             "purpose": "the first on-chain anchor of the CQ Labs receipt chain"},
            "success", None,
            prior_generation_tail={"prev_generation_id": "aat-gen2", "tail_record_hash": GEN2_HEAD})
    anchor = rec(1, "tool_call",
                 {"act": "on-chain anchor of the receipt chain",
                  "anchored_head": GEN2_HEAD,
                  "tx_hash": ANCHOR_TX,
                  "block": ANCHOR_BLOCK,
                  "network": "base-sepolia",
                  "method": "self-transfer with embedded head data (0 value)"},
                 "success", g["record_id"], phase="post_execution")
    anchor["authorization_record_id"] = g["record_id"]
    close = rec(2, "lifecycle", {"event": "session_close"}, "success", anchor["record_id"])
    comp = rec(3, "lifecycle",
               {"event": "completeness_statement",
                "scope": "the first anchoring session — every record of this generation, and no record outside it",
                "as_of": aat.now_ms(),
                "record_count": 3,
                "set_digest": hashlib.sha256(",".join(r["record_id"] for r in [g, anchor, close]).encode()).hexdigest()},
               "success", close["record_id"])

    records = [g, anchor, close, comp]
    prev = None
    for i, r in enumerate(records):
        r["prev_hash"] = prev
        prev = hashlib.sha256(jcs(r)).hexdigest()
        r["record_hash"] = prev
        records[i] = r

    OUT.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n",
                   encoding="utf-8")

    # verify
    lines = [json.loads(l) for l in OUT.read_text(encoding="utf-8").splitlines() if l.strip()]
    p = None
    ok = True
    for e in lines:
        stored = e.pop("record_hash")
        expect = hashlib.sha256(jcs({k: v for k, v in e.items() if k != "record_hash"})).hexdigest()
        ok = ok and e["prev_hash"] == p and expect == stored
        p = stored
    splice_ok = lines[0]["prior_generation_tail"]["tail_record_hash"] == GEN2_HEAD
    print(f"gen3 written: {len(lines)} records, head {prev[:16]}… | VERIFIED: {ok} | splice to gen2: {splice_ok}")
    return 0 if (ok and splice_ok) else 1


if __name__ == "__main__":
    sys.exit(main())
