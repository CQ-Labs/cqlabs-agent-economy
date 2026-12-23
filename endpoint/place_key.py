#!/usr/bin/env python3
"""O-2 placement — PRIME types a secret from the paper backup onto this
machine at a hidden prompt. The Mac-side act of the custody ceremony
(runbook Step 3's restore direction, before any file exists to rehearse).

What it is: a hidden-prompt writer. The material is typed at a getpass
prompt — never an argument, never an editor buffer (no cloud-autosave
hazard), never a shell history line. With --expect, the material must
derive the expected public address BEFORE anything is written; a mismatch
refuses the write outright. Stored bare: whitespace-stripped, no trailing
newline (byte-parity with the source files), mode 0600.

Born declared (UC-001):
  identity  : endpoint/place_key.py — the O-2 placement tool (paper -> disk)
  home      : CQ-Labs/cqlabs-agent-economy, endpoint/place_key.py
  owes      : o2-key-custody.md (the key law) · KEY-HANDLING.md §2–3
  verifier  : key_rehearsal.py --key-file (re-rehearse the placed file);
              with --expect the placement itself refuses on derive mismatch
  supersedes: nothing (the runbook's local-editor transcription path remains
              lawful for the box that HOLDS the digital files; this tool
              closes its cloud-autosave hazard on a restore box)

No secret material is ever printed, logged, or echoed — output names paths,
byte counts, and verdicts only.

Run: python -I endpoint/place_key.py --out <path> [--expect 0xADDRESS]
"""
import argparse
import getpass
import sys
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser(description="O-2 placement (no secrets in output)")
    ap.add_argument("--out", required=True, help="destination file OUTSIDE any repo")
    ap.add_argument("--expect", help="optional: the wallet address the material must derive (0x…)")
    ap.add_argument("--force", action="store_true", help="allow overwriting an existing file")
    a = ap.parse_args()

    out = Path(a.out).expanduser()
    if out.exists() and not a.force:
        print(f"REFUSED: {out} already exists (use --force to overwrite)")
        return 2

    raw = getpass.getpass("paste the material from the paper backup (input hidden): ").strip()
    if not raw:
        print("REFUSED: empty input — nothing written")
        return 2
    bare = raw[2:] if raw[:2].lower() == "0x" else raw

    if a.expect:
        from eth_account import Account
        try:
            acct = Account.from_key(bare)
        except Exception as exc:
            print(f"REFUSED: the material does not parse as a private key "
                  f"({type(exc).__name__}) — nothing written")
            return 2
        if acct.address.lower() != a.expect.strip().lower():
            print(f"REFUSED: derives {acct.address[:12]}…, expected "
                  f"{a.expect.strip()[:12]}… — nothing written")
            return 1
        print(f"  verifies: derives the expected address {acct.address[:12]}…")

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(bare, encoding="utf-8")
    out.chmod(0o600)
    print(f"placed: {out} ({len(bare.encode('utf-8'))} bytes, mode 0600)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
