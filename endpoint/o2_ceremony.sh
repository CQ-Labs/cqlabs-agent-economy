#!/usr/bin/env bash
# O-2 key backup ceremony — the whole plumbing in one command.
# Run from YOUR OWN Git Bash window (the passphrase prompt is interactive and
# must never pass through any agent, chat, or script argument).
#
#   bash endpoint/o2_ceremony.sh
#
# What it does, in order:
#   1. sanity-checks the key files exist (sizes only — contents never read)
#   2. builds the encrypted bundle (AES-256 + PBKDF2 600k, interactive passphrase)
#   3. removes the plaintext intermediate
#   4. walks you through the paper rehearsal (paste each key FROM THE PAPER
#      SHEET at the hidden prompt)
#
# The paper transcription itself (Step 1 of the runbook) stays manual by law —
# hand transcription is what keeps the master copy off every machine.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
KEYS_DIR="$REPO/../.keys"
BUNDLE="$REPO/../nexus-keys-o2.tgz.enc"

echo "=== O-2 ceremony ==="

# 1. sanity: the materials exist, sizes only
for f in client-private.key receive-private.key; do
  p="$KEYS_DIR/$f"
  [ -f "$p" ] || { echo "MISSING: $p — nothing done"; exit 1; }
  echo "  found $f ($(wc -c < "$p") bytes)"
done
command -v openssl >/dev/null || { echo "openssl not found"; exit 1; }

# 2. the encrypted bundle — passphrase prompted interactively, never an argument
echo "-- building the encrypted bundle (choose the passphrase now; store it SEPARATELY from the paper sheets) --"
tar czf "$REPO/../nexus-keys-o2.tgz" -C "$(dirname "$KEYS_DIR")" .keys
openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt \
  -in "$REPO/../nexus-keys-o2.tgz" -out "$BUNDLE"
rm "$REPO/../nexus-keys-o2.tgz"
echo "  bundle written: $BUNDLE ($(wc -c < "$BUNDLE") bytes); plaintext intermediate removed"

# 3. the rehearsal — paste each key FROM THE PAPER SHEET at the hidden prompt
echo ""
echo "-- REHEARSAL: transcribe the keys onto paper FIRST (runbook Step 1), then paste each from PAPER at the hidden prompt --"
# the rehearsal python — cross-box: the repo venv, a beside-repo venv, then the Windows layout
PY=""
for cand in "$REPO/.venv/bin/python" "$REPO/../.venv/bin/python" "$REPO/../.venv/Scripts/python.exe"; do
  [ -x "$cand" ] && { PY="$cand"; break; }
done
[ -n "$PY" ] || { echo "no venv python found — build it first (the handoff bootstrap step 2)"; exit 1; }
read -rp "  is the paper transcription done? [y/N] " yn
if [[ "$yn" =~ ^[Yy]$ ]]; then
  echo "  [1/2] pay-agent working key (paper -> hidden prompt):"
  "$PY" -I "$REPO/endpoint/key_rehearsal.py" --stdin --expect 0xaE8D510479e58809677fFaf5390B2f2FDc4728e4
  echo "  [2/2] merchant treasury key (paper -> hidden prompt):"
  "$PY" -I "$REPO/endpoint/key_rehearsal.py" --stdin --expect 0xeDCA4915a753bd634dDA143A06FeBb26DD493320
  echo ""
  echo "=== ceremony complete — bundle + rehearsal. Storage per the runbook: paper x2 (safe + offsite), bundle with the offsite copy, passphrase SEPARATE. ==="
else
  echo "  bundle done; rehearsal deferred — run bash endpoint/o2_ceremony.sh again after transcribing, or run the two key_rehearsal.py --stdin commands directly."
fi
