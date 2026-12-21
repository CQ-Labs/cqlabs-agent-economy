#!/usr/bin/env python3
"""AAT generation-1 builder — the x402 self-loop validation session.

Thin wrapper over log/aat.py (the AAT-12 core: record construction, §6.1 hash
law, §3.2 splice, verification). Generation 1 splices the legacy
sha256(prev|entry) chain via prior_generation_tail and lives at aat-gen1.jsonl.
The generation file is append-only and byte-stable — rebuild is not part of
normal operation; --check is the standing regression.

Usage: python3 aat_build.py        # build + verify + write aat-gen1.jsonl
       python3 aat_build.py --check # verify existing aat-gen1.jsonl
"""
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import aat  # noqa: E402  (the AAT-12 core — record/hash/verify primitives)

HERE = Path(__file__).parent
OUT = HERE / "aat-gen1.jsonl"
SESSION_ID = aat.new_session_id()


def build() -> list:
    tail = aat.legacy_tail()
    records = []
    sid = SESSION_ID

    # 1. genesis (§8.1) — splice to the legacy generation
    g = aat.make_record(0, sid, "lifecycle",
                        {"event": "session_start",
                         "purpose": "the x402 self-loop validation — the first machine payment on the CQ Labs rail"},
                        "success", None,
                        record_phase="concurrent",
                        prior_generation_tail={
                            "prev_generation_id": "cqlabs-legacy-chain-20261221",
                            "tail_record_hash": tail,
                        })
    records.append(g)

    # 2. pre-execution decision (§4.3 — the payment moves money)
    pre = aat.make_record(1, sid, "decision",
                          {"intent": "settle 1.50 USDC (base-sepolia) for the report at /report",
                           "authorization_record_id": None,
                           "rail": "x402 self-facilitated, EIP-3009 TransferWithAuthorization"},
                          "success", g["record_id"], record_phase="pre_execution")
    records.append(pre)

    # 3. the settlement act (post-execution, linked to its pre record)
    post = aat.make_record(2, sid, "tool_call",
                           {"endpoint": "/report",
                            "network": "base-sepolia",
                            "asset": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
                            "amount_raw": 1500000,
                            "tx_hash": "778a1139ba76a6d793b14bae6cebf5eb0845dc35e45f6ed6461a2f5176b20d21",
                            "verifier": "on-chain USDC balance-delta poll (>= 1500000 raw, 90s window, public RPC)",
                            "audit_depth": "EIP-712 signer recovery + authorization field checks + nonce replay gate + balance-delta poll; the law-check capability remains a named STUB",
                            "released_bytes": 5218},
                           "success", pre["record_id"], record_phase="post_execution")
    post["authorization_record_id"] = pre["record_id"]
    records.append(post)

    # 4. session close (§8.3)
    close = aat.make_record(3, sid, "lifecycle", {"event": "session_close"},
                            "success", post["record_id"], record_phase="concurrent")
    records.append(close)

    # 5. completeness statement (§8.5)
    comp = aat.make_record(4, sid, "lifecycle",
                           {"event": "completeness_statement",
                            "scope": "the x402 self-loop validation session — every record of this generation, and no record outside it",
                            "as_of": aat.now_ms(),
                            "record_count": 4,
                            "set_digest": hashlib.sha256(",".join(r["record_id"] for r in records).encode()).hexdigest()},
                           "success", close["record_id"], record_phase="concurrent")
    records.append(comp)

    aat.hash_chain(records)
    OUT.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n",
                   encoding="utf-8")
    return records


def check() -> bool:
    return aat.verify_generation(OUT)


if __name__ == "__main__":
    if "--check" in sys.argv:
        sys.exit(0 if check() else 1)
    build()
    sys.exit(0 if check() else 1)
