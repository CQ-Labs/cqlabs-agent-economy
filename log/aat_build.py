#!/usr/bin/env python3
"""AAT generation builder + verifier — draft-sharif-agent-audit-trail-12 shaped.

Generation 1 of the CQ Labs receipt chain: the x402 self-loop validation session.
Splices the legacy sha256(prev|entry) chain via prior_generation_tail (§3.2);
hashes per §6.1: prev_hash(N) = hex(SHA-256(JCS(record(N-1)))). JCS per RFC 8785
for this corpus's value domain (strings + integers within ±2^53): sort_keys,
compact separators, no floats.

Usage: python3 aat_build.py        # build + verify + write aat-gen1.jsonl
       python3 aat_build.py --check # verify existing aat-gen1.jsonl
"""
import hashlib
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).parent
LEGACY = HERE / "receipts.jsonl"
OUT = HERE / "aat-gen1.jsonl"
AGENT_ID = "urn:cq-labs:agent:authority-endpoint"
PRINCIPAL = {
    "principal_type": "organization",
    "principal_id": "CQ Labs",
    "authority_ref": "https://github.com/CQ-Labs/cqlabs-agent-economy",
}
SESSION_ID = str(uuid.uuid4())
SCHEMA_VERSION = "draft-sharif-agent-audit-trail-12"
TRUST_LEVEL = "L1"  # self-recorded, self-signed — declared, per §5.1

# the legacy chain's head — the generation splice target
def legacy_tail() -> str:
    head = None
    for line in LEGACY.read_text(encoding="utf-8").splitlines():
        if line.strip():
            head = json.loads(line)["hash"]
    return head


def jcs(obj) -> bytes:
    """RFC 8785 canonical JSON for this corpus's value domain
    (strings + integers only — no floats, so sort_keys+compact is JCS)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def base_record(seq, session_id, action_type, action_detail, outcome,
                parent_record_id, prev_hash, record_phase="concurrent", **extra):
    rec = {
        "record_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "agent_id": AGENT_ID,
        "principal": PRINCIPAL,
        "agent_version": "0.1.0",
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
    rec.update(extra)
    return rec


def build():
    tail = legacy_tail()
    records = []
    prev_hash = None      # genesis
    parent = None
    sid = SESSION_ID

    # 1. genesis (§8.1) — splice to the legacy generation
    g = base_record(0, sid, "lifecycle",
                    {"event": "session_start",
                     "purpose": "the x402 self-loop validation — the first machine payment on the CQ Labs rail"},
                    "success", parent, prev_hash,
                    recording_mode="self",
                    prior_generation_tail={
                        "prev_generation_id": "cqlabs-legacy-chain-20261221",
                        "tail_record_hash": tail,
                    })
    g["record_phase"] = "concurrent"
    records.append(g)

    # 2. pre-execution decision (§4.3 — the payment moves money)
    pre = base_record(1, sid, "decision",
                      {"intent": "settle 1.50 USDC (base-sepolia) for the report at /report",
                       "authorization_record_id": None,
                       "rail": "x402 self-facilitated, EIP-3009 TransferWithAuthorization"},
                      "success", g["record_id"], None, record_phase="pre_execution")
    records.append(pre)

    # 3. the settlement act (post-execution, linked to its pre record)
    post = base_record(2, sid, "tool_call",
                       {"endpoint": "/report",
                        "network": "base-sepolia",
                        "asset": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
                        "amount_raw": 1500000,
                        "tx_hash": "778a1139ba76a6d793b14bae6cebf5eb0845dc35e45f6ed6461a2f5176b20d21",
                        "verifier": "on-chain USDC balance-delta poll (>= 1500000 raw, 90s window, public RPC)",
                        "audit_depth": "EIP-712 signer recovery + authorization field checks + nonce replay gate + balance-delta poll; the law-check capability remains a named STUB",
                        "released_bytes": 5218},
                      "success", pre["record_id"], None, record_phase="post_execution")
    post["authorization_record_id"] = pre["record_id"]
    records.append(post)

    # 4. session close (§8.3)
    close = base_record(3, sid, "lifecycle",
                        {"event": "session_close"},
                        "success", post["record_id"], None, record_phase="concurrent")
    records.append(close)

    # 5. completeness statement (§8.5)
    comp = base_record(4, sid, "lifecycle",
                       {"event": "completeness_statement",
                        "scope": "the x402 self-loop validation session — every record of this generation, and no record outside it",
                        "as_of": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
                        "record_count": 4,
                        "set_digest": hashlib.sha256(",".join(r["record_id"] for r in records).encode()).hexdigest()},
                       "success", close["record_id"], None, record_phase="concurrent")
    records.append(comp)

    # the §6.1 hash law: prev_hash(N) = hex(SHA-256(JCS(record(N-1))))
    prev_hash = None
    for i, r in enumerate(records):
        r["prev_hash"] = prev_hash
        prev_hash = hashlib.sha256(jcs(r)).hexdigest()
        r["record_hash"] = prev_hash  # the verifier recomputes this
        records[i] = r

    OUT.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n",
                   encoding="utf-8")
    return records


def check() -> bool:
    lines = [json.loads(l) for l in OUT.read_text(encoding="utf-8").splitlines() if l.strip()]
    prev_hash = None
    for i, e in enumerate(lines):
        stored = e.pop("record_hash")
        if i == 0:
            tail = e.get("prior_generation_tail", {}).get("tail_record_hash")
            legacy_head = legacy_tail()
            if tail != legacy_head:
                print(f"SPLICE BROKEN: prior_generation_tail {tail} != legacy head {legacy_head}")
                return False
        expect = hashlib.sha256(jcs(e)).hexdigest()
        if e["prev_hash"] != prev_hash or expect != stored:
            print(f"HASH BROKEN at sequence {e['sequence_number']}: expected {expect[:16]}…")
            return False
        prev_hash = stored
    print(f"AAT GENERATION VERIFIED — {len(lines)} records, head={prev_hash[:16]}…, spliced from legacy head {legacy_tail()[:16]}…")
    return True


if __name__ == "__main__":
    if "--check" in sys.argv:
        sys.exit(0 if check() else 1)
    build()
    sys.exit(0 if check() else 1)
