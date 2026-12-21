# endpoint/ — x402 machine-payment rail (validation rung 1: the self-loop kill)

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

## Known v0 limits (named plainly)

- Nonce replay set is in-memory — single-process only; restart wipes it.
- Balance-delta baseline is taken at server start and assumes the receive
  address receives only payments from this flow; sequential payments assumed.
- If a signed payment settles on-chain but the release fails, that nonce is
  burned (safe-by-default: replay is blocked; the funds were honestly paid).
- localhost only (rung 1 scope). No TLS, no rate limiting, no auth beyond the
  payment itself.

## Rung-2 path (public reachability)

1. Port server.py to Cloudflare Workers (deterministic code ports cleanly;
   balance-delta polling becomes a Workers cron/durable-object or a
   facilitator-side check). Serve at an HTTPS route — x402's natural habitat.
2. Publish the endpoint URL in `.well-known/agent.json` so any external agent
   can discover and pay.
3. Then (rung 3): mainnet USDC — same code, chainId 8453, real price.

## Law notes

- COST LAW: $0 fiat spend — testnet only, faucet-funded, no accounts created by
  this code.
- THE WALL: no member data, no estate-internal material, no LLM calls — the
  entire rail is deterministic Python.
- TRUTH-IN-MANIFEST: the law-check capability remains a named STUB elsewhere in
  this repo; nothing in this endpoint claims to be it. Every response names its
  own audit depth.
- KEY-HANDLING: see `KEY-HANDLING.md` at the repo root (binding).
