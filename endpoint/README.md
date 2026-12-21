# endpoint/ — x402 machine-payment rail + law-check evaluator v0.1

Two deterministic services, no LLM anywhere:

1. **The x402 rail** (validation rung 1: the self-loop kill) — one of our own
   agents pays our own endpoint for a digital good
   (`reports/agents-with-money-v0.md`, 1.50 USDC) and the settlement is
   verifiable ON-CHAIN on Base Sepolia. Deterministic code end to end — no
   third-party facilitator, no paid services, $0 fiat spend (testnet only,
   faucet-funded). The WILD evidence is the on-chain transaction, verifiable
   by anyone at `https://sepolia.basescan.org/tx/<hash>`.
2. **The law-check evaluator v0.1** (replaces the named STUB) —
   `POST /law-check` runs the D1-D8-conformant deterministic gate suite on a
   counterparty payload and returns an ERC-8004-aligned verdict. See
   "Evaluator v0.1" below.

Public reachability is NOT part of this rung — the server binds to localhost.
The Cloudflare package (`wrangler.toml` + `worker.js`) ships ready-to-deploy;
deploy is PRIME's hand-gate (no `wrangler login`/`wrangler deploy` was run in
this build).

One of our own agents pays our own endpoint for a digital good
(`reports/agents-with-money-v0.md`, 1.50 USDC) and the settlement is verifiable
ON-CHAIN on Base Sepolia. Deterministic code end to end — no LLM anywhere in the
flow, no third-party facilitator, no paid services, $0 fiat spend (testnet only,
faucet-funded). The WILD evidence is the on-chain transaction, verifiable by
anyone at `https://sepolia.basescan.org/tx/<hash>`.

Public reachability is NOT part of rung 1 — the server binds to localhost. That
is rung 2 (below).

## Architecture

```
 client.py (pay-agent)                     server.py (CQ Labs endpoint)
 ---------------------                     ---------------------------
 GET /report  ----------------------------> no X-PAYMENT -> 402
                                           402 accepts block:
                                             scheme "exact", network "base-sepolia",
                                             maxAmountRequired "1500000" ($1.50),
                                             payTo <CQ receive address>,
                                             asset <USDC>, extra {name "USD Coin", version "2"}
 build authorization:
   from=client, to=payTo, value=1500000,
   validAfter=now-60, validBefore=now+600,
   nonce=random 32 bytes
 sign EIP-712 TransferWithAuthorization:
   domain {USDC / 2 / 84532 / USDC}
 |
 | (self-facilitated settlement:
 |  client broadcasts the transfer itself)
 v
 broadcast transferWithAuthorization
 (from,to,value,validAfter,validBefore,
  nonce,v,r,s) to the USDC contract,
 signed + gas-paid by the CLIENT wallet
 wait for tx receipt
 |
 v
 GET /report + X-PAYMENT -----------------> decode base64 payload
   (b64 JSON: signature,                     recover EIP-712 signer
    authorization{...}, txHash)              checks: signer==from, value==amount,
                                             to==payTo, validBefore>now>validAfter,
                                             nonce unseen
                                             ON-CHAIN: poll balanceOf(payTo) delta
                                             >= 1500000 via public RPC (90s)
                                           release:
 <------- 200 + report markdown + --------  200 + X-PAYMENT-RESPONSE
   X-PAYMENT-RESPONSE header                 {success:true, txHash}
 print receipt: tx hash, gas,               (addresses public; keys never render —
  amount, cost basis                         KEY-HANDLING.md at repo root)
```

### The self-facilitated note

Production x402 typically places a facilitator service between client and server:
the server hands the payment to the facilitator, which verifies and settles. In
this v0 rail there is NO facilitator — the client pay-agent broadcasts the
on-chain transfer itself and pays its own gas; the server independently verifies
settlement by watching the chain (balance delta at the receive address). Two
agents on our own stack prove the rail with zero trusted intermediaries. A
facilitator (or x402-compatible verifier) slots into rung 2+ without changing the
wire format.

### On-chain settlement proof

The server does not trust the client's claim. It:

1. Recovers the EIP-712 signer from the payment signature (must equal
   `authorization.from`).
2. Checks value / payee / validity window / nonce replay.
3. Polls `balanceOf(payTo)` on Base Sepolia via the public RPC
   (`https://sepolia.base.org`, no API key) until the balance rises by at least
   `maxAmountRequired` — a 90-second window. Only then is the good released.

Anyone can verify the settlement independently on sepolia.basescan.org.

## Runbook

Setup (venv lives OUTSIDE the repo):

```bash
cd D:/NEXUS/tmp/20261221-wild-test
py -3 -m venv .venv
.venv/Scripts/python -m pip install eth-account web3 flask requests
```

Keys (per KEY-HANDLING.md at the repo root — read it before touching keys):
private keys live ONLY in `D:/NEXUS/tmp/20261221-wild-test/.keys/`, outside the
repo, never printed or committed; addresses (public) are in
`.keys/addresses.json`.

```bash
.venv/Scripts/python keygen.py   # one-shot: generates client + receive wallets
```

Run LIVE (after the client wallet is faucet-funded: >=0.001 ETH for gas,
>=1.5 USDC for payment):

```bash
.venv/Scripts/python endpoint/server.py        # terminal 1 (localhost:5000)
.venv/Scripts/python endpoint/client.py        # terminal 2 - executes the kill
```

Unfunded? Run the watcher — it fires the kill the moment funds land:

```bash
.venv/Scripts/python endpoint/watch_kill.py    # polls every 60s, auto-fires
```

Dry-run proof (no funds anywhere — proves everything except the broadcast leg):

```bash
.venv/Scripts/python endpoint/server.py --dry-run
.venv/Scripts/python endpoint/client.py --dry-run
```

The dry-run still signs real EIP-712 authorizations, the server still recovers
the signer and checks every field, and the client additionally `eth_call`s the
exact signed `transferWithAuthorization` against the REAL USDC proxy: with a
valid window and unused nonce, FiatToken's check order (window -> signature ->
balance) means a revert of `amount exceeds balance` proves the selector, window,
nonce and signature all verify on-chain — only the funds are missing.

## Config constants

| Constant | Value |
|---|---|
| Chain | Base Sepolia, chainId 84532 |
| RPC | `https://sepolia.base.org` (public, keyless) |
| Asset | USDC `0x036CbD53842c5426634e7929541eC2318f3dCF7e` (6 decimals; name/symbol/decimals verified on-chain) |
| EIP-712 domain | `{name: "USDC", version: "2", chainId: 84532, verifyingContract: <USDC>}` |

> **On-chain verified domain note (2026-12-21):** the Base Sepolia USDC FiatToken
> signs with domain name **"USDC"**, not "USD Coin" (the Base-mainnet convention
> quoted in some x402 docs). Verified two ways against the deployed contract:
> `DOMAIN_SEPARATOR()` on-chain equals
> `keccak256(abi.encode(EIP712DomainTypehash, keccak256("USDC"), keccak256("2"), 84532, <USDC>))`,
> and only the `"USDC"/2` signature passes the contract's own check in
> `eth_call` ("USD Coin"/2 reverts `FiatTokenV2: invalid signature`). The 402's
> `extra` block publishes this domain; clients build their signature from it.
| Price | `1500000` raw = 1.50 USDC |
| Server | `http://127.0.0.1:5000` (rung 1: localhost only) |

## Evaluator v0.1 — the law-check (`POST /law-check`)

The named STUB is gone. `law_check.py` runs four deterministic gates on a
counterparty payload (`agent_registration_url` or inline `registration`,
`payment_addresses[]`, `principal_claim{name, responsibility_url}`,
`receipt_chain_url`) and returns an ERC-8004-aligned verdict:

| Gate | Weight | What runs |
|---|---|---|
| registration | 20 | parses + carries the mandatory ERC-8004 registration-file fields (presence-checked: name, description, url, version, provider.organization, provider.url) |
| principal_of_record | 30 | principal named (name + responsibility URL); absence = typed refusal `CQL_NO_PRINCIPAL` |
| payment_taint | 30 | every address screened against the OFAC SDN digital-currency list; a hit = typed refusal `CQL_SANCTIONS_HIT` |
| receipt_chain | 20 | any presented chain verified (legacy `log/verify.py` law, or AAT-12 `log/aat.py` law) |

Verdict forms (ruled D3): refusal-class verdicts are BINARY (response 0,
`verdict_class: "refused"`, named findings); depth-checked verdicts carry the
scored 0-100 spectrum (weights above; `not_presented` gates earn 0 and are
named — the score is never renormalized). Every verdict carries its full
`audit_depth` string, which names what ran AND what did not (truth-in-manifest).

Ruled D2 (self-jobs): a counterparty that IS us (cqlabs.co surfaces,
github.com/CQ-Labs, the `urn:cq-labs:` namespace, a principal named CQ Labs)
is validated like any other but the verdict is marked `self_attested: true`
with a standing note — it is NOT counted toward third-party standing.

Ruled D5 (receipts): every verdict and every payment act lands as an AAT-12
record in `log/aat-gen2.jsonl` (generation 2, spliced to generation 1's head).
Money-moving releases emit a pre_execution + post_execution pair linked by
`authorization_record_id`.

### The OFAC taint gate (P-2 — born before charging)

`taint_gate.py` screens addresses against the OFAC SDN digital-currency
address data (OFAC Sanctions List Service export, publication 2026-12-17,
Last-Modified 2026-12-18; 528 addresses across 16 symbols, embedded snapshot
committed at `data/ofac_digital_currency_addresses.json`). The payment handler
screens the PRESENTED payer before any verification effort is spent — a hit is
a 403 typed refusal (`CQL_SANCTIONS_HIT`, outcome denied, record_phase
pre_execution) receipted in the chain. Live payments fail CLOSED if the screen
is unavailable (fetch fails AND no cached snapshot); dry-runs proceed with the
caveat named in their receipt. If the live fetch fails, the committed cache is
used and its staleness is NAMED in the result; refresh with
`python -I endpoint/taint_gate.py --refresh`.

Ruled D4 (bonding — documented, not built): the ruled design is the
**underwriter-escrow model** — an underwriter posts escrow against a job's
verdict; the escrow releases on the evaluator's deterministically-verifiable
outcome; disputes replay the receipt chain. This endpoint never holds bonded
funds; the network bonding layer (underwriter registry, escrow contracts,
arrangement flow) is out of v0.1 scope by rule.

### What v0.1 still does NOT check (named in every verdict)

- ERC-8004 on-chain identity-registry reads (the smart-contract layer).
- Registration ownership / signatures / liveness — fields are presence-checked
  only.
- The responsibility URL is never fetched or resolved.
- Receipt-chain CONTENT beyond hash linkage.
- Reputation, history, or anything model-based (no LLM anywhere, ever).

## Tests

```bash
.venv/Scripts/python -I endpoint/test_evaluator.py   # 23 checks: taint gate, law-check,
                                                     # the 6 rejection proofs, P-2, D5 pair,
                                                     # D2 marking, AAT gen1/gen2 regressions
node endpoint/worker.test.js                         # (any node >= 18) worker.js vectors:
                                                     # keccak256 + ecrecover + chain verifies
```

The suite is deterministic and offline (OFAC screening uses the committed
snapshot; payments use throwaway keys — the `.keys/` wallets are never read).
The worker.js crypto was additionally cross-validated against the same vectors
in a live browser JS engine at build time (16/16).

## Cloudflare package (`wrangler.toml` + `worker.js`)

The whole surface — 402 quote, payment path, law-check evaluator, health —
wrapped as a Worker fetch handler. **Deploy is PRIME's hand-gate: nothing was
deployed, no account created, no `wrangler login` run in this build.** Deploy
steps are in the `wrangler.toml` header.

Honest Worker-isolate limitations:

- The receipt chain, the nonce-replay set, and the settlement baseline are
  per-isolate globals; an isolate eviction resets them. Persistence requires a
  KV binding — named follow-up, none created in this build.
- The OFAC snapshot is embedded at package time
  (`data/ofac_snapshot.generated.js`): snapshot freshness is a DEPLOY-TIME
  property in v0.1. Runtime re-fetch of the 5.8 MB SDN export would exceed
  Worker CPU limits; KV + cron is the named follow-up.
- EIP-712 signer recovery uses a self-contained pure-JS keccak256 + secp256k1
  ecrecover (Web Crypto has no secp256k1); validated against eth_account-
  generated vectors (`tests/eip712_vectors.json`) in a live JS engine.
- The 90s balance-delta settlement window bumps against Worker wall-clock
  guidance; a facilitator or Durable Object is the named production follow-up.

## Known v0 limits of the rail (named plainly)

- Nonce replay set is in-memory — single-process only; restart wipes it.
- Balance-delta baseline is taken at server start and assumes the receive
  address receives only payments from this flow; sequential payments assumed.
- If a signed payment settles on-chain but the release fails, that nonce is
  burned (safe-by-default: replay is blocked; the funds were honestly paid).
- localhost only (this rung's scope). No TLS, no rate limiting, no auth beyond
  the payment itself.

## Rung-2 path (public reachability)

1. DONE (this build): the Cloudflare package exists (`wrangler.toml` +
   `worker.js`), validated but NOT deployed — deploy is PRIME's hand-gate.
2. Publish the endpoint URL in `.well-known/agent.json` so any external agent
   can discover and pay.
3. Then (rung 3): mainnet USDC — same code, chainId 8453, real price.

## Law notes

- COST LAW: $0 fiat spend — testnet only, faucet-funded, no accounts created by
  this code.
- THE WALL: no member data, no estate-internal material, no LLM calls — the
  entire rail and evaluator are deterministic code.
- TRUTH-IN-MANIFEST: the law-check is evaluator v0.1 and says exactly that —
  every verdict names its own audit depth, including what it does NOT check.
- MERCHANT BOUNDARY (ruled D7): the endpoint never becomes a transfer service;
  it takes custody of no third-party funds and holds no plaintext keys.
- KEY-HANDLING: see `KEY-HANDLING.md` at the repo root (binding).
