#!/usr/bin/env python3
"""NEXUS public receipt log — chain builder and verifier.

Every receipt is chained: hash(n) = sha256(hash(n-1) + canonical_json(entry_n - hash)).
Tampering with any entry breaks every subsequent link. Run:

    python3 verify.py            # build receipts.jsonl from receipts.json, verify, print status
    python3 verify.py --check    # verify existing receipts.jsonl only (no rebuild)
"""
import hashlib, json, sys
from pathlib import Path

HERE = Path(__file__).parent

def canonical(e: dict) -> bytes:
    return json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

def build():
    entries = json.loads((HERE / "receipts.json").read_text(encoding="utf-8"))
    prev = "GENESIS"
    out = []
    for i, e in enumerate(entries, 1):
        body = dict(e)
        h = hashlib.sha256(prev.encode() + b"|" + canonical(body)).hexdigest()
        body["n"] = i
        body["prev"] = prev
        body["hash"] = h
        out.append(body)
        prev = h
    (HERE / "receipts.jsonl").write_text(
        "\n".join(json.dumps(e, ensure_ascii=False) for e in out) + "\n", encoding="utf-8")
    return out

def check() -> bool:
    lines = [json.loads(l) for l in (HERE / "receipts.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    prev = "GENESIS"
    for e in lines:
        body = {k: v for k, v in e.items() if k != "hash"}
        expect = hashlib.sha256(prev.encode() + b"|" + canonical({k: body[k] for k in ["ts", "act", "artifact", "note"]})).hexdigest()
        if expect != e["hash"] or body["prev"] != prev:
            print(f"BROKEN at entry n={e.get('n')}: {expect} != {e['hash']}")
            return False
        prev = e["hash"]
    print(f"CHAIN VERIFIED — {len(lines)} receipts, head={prev[:16]}…")
    return True

if __name__ == "__main__":
    if "--check" in sys.argv:
        sys.exit(0 if check() else 1)
    out = build()
    ok = check()
    sys.exit(0 if ok else 1)
