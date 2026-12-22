#!/usr/bin/env python3
"""O-2 restore rehearsal — verifies that wallet key material derives the
expected address. The material is NEVER printed, logged, or written to disk
by this tool; the verdict line names the public address only.

Two modes:
  file mode : python -I endpoint/key_rehearsal.py --key-file <path> --expect 0xADDRESS
  stdin mode: python -I endpoint/key_rehearsal.py --stdin --expect 0xADDRESS
              (the paper-transcription test — paste the key from the paper
               backup; input is hidden by getpass, nothing echoes)

stdin mode is the real rehearsal: it proves the BACKUP, not the source file.
Exit 0 = PASS, 1 = address mismatch, 2 = material did not parse.
"""
import argparse
import getpass
import sys
from pathlib import Path

from eth_account import Account


def main() -> int:
    ap = argparse.ArgumentParser(description="O-2 restore rehearsal (no secrets in output)")
    ap.add_argument("--key-file", help="path to a key file OUTSIDE any repo (file mode)")
    ap.add_argument("--stdin", action="store_true", help="paste the key interactively (hidden)")
    ap.add_argument("--expect", required=True, help="the expected public address (0x…)")
    a = ap.parse_args()

    if a.stdin:
        raw = getpass.getpass("paste the key material from the backup (input hidden): ").strip()
    elif a.key_file:
        raw = Path(a.key_file).read_text(encoding="utf-8").strip()
    else:
        print("REHEARSAL FAIL: one of --key-file / --stdin is required")
        return 2
    if not raw:
        print("REHEARSAL FAIL: empty input")
        return 2
    try:
        acct = Account.from_key(raw)
    except Exception as exc:
        print(f"REHEARSAL FAIL: the material does not parse as a private key ({type(exc).__name__})")
        return 2

    expected = a.expect.strip().lower()
    got = acct.address.lower()
    if got == expected:
        print(f"REHEARSAL PASS: derives the expected address {acct.address[:12]}…")
        return 0
    print(f"REHEARSAL FAIL: derives {got[:12]}…, expected {expected[:12]}…")
    return 1


if __name__ == "__main__":
    sys.exit(main())
