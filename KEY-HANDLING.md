# KEY-HANDLING.md — machine-wallet key rules (binding)

This surface runs machine payments (x402 on Base). Wallets that sign payments are
machine infrastructure. These rules are binding on every agent and human operating
this repo. They exist so a leaked testnet key is a non-event and a leaked mainnet key
is a bounded one.

## 1. Dedicated wallets only

- Payment wallets are generated per-purpose (client pay-agent, merchant receive) and
  hold NOTHING except payment rail funds. They never hold estate funds, never
  interact with other contracts, never sign anything except the payment flow.
- One wallet = one role. No reuse across environments (dev vs prod vs testnet chains).

## 2. Keys live outside the repo — always

- Private keys and mnemonics live ONLY in a scratch directory outside every git
  repository (this build: `D:/NEXUS/tmp/20261221-wild-test/.keys/`), never inside
  the repo tree.
- The repo `.gitignore` excludes `.keys/` and `.env` regardless — defense in depth,
  so a future key that drifts into the repo cannot be committed.
- Keys are never git-added, never committed, never pushed. If a key ever lands in
  git history, the wallet is treated as compromised (§6) — history scrubbing is not
  a remedy.

## 3. Keys never render

- Private keys and mnemonics are NEVER printed, logged, echoed into receipts, ledgers,
  commit messages, error output, or reports. Not even truncated. Not even on testnet.
- ADDRESSES (public keys' on-chain form) may appear anywhere — they are the public face.
- Config by environment variable / file path reference only; code reads the key file,
  never a key literal.

## 4. Small balances

- Machine hot wallets carry the minimum working balance (testnet: whatever the faucet
  gives; mainnet at scale: a per-wallet ceiling, auto-swept above it). A hot wallet's
  maximum loss is its balance, by design.

## 5. Cold migration at scale

- When balances at a merchant/receiving address grow past the per-wallet ceiling,
  sweep to cold storage on a schedule. Hot keys are burnable; cold reserves are not
  connected to any machine flow.

## 6. Compromise = revoke + regenerate

- A suspected leak means the wallet is DEAD, immediately: stop using it, move or
  abandon its balance, generate a fresh wallet, re-point configuration. There is no
  "rotate later". For smart-account/allowance flows, revoke any live allowances from
  the compromised wallet before retiring it.
- The incident is logged in the public receipt log (act: `key-compromise`) — no
  details beyond the affected ADDRESS.

## 7. Testnet discipline

- Testnet keys follow ALL of the above rules identically. Testnet is the rehearsal;
  a rehearsal that mishandles keys teaches the wrong habit.
