# CQ Labs Trust Layer — MCP server

Deterministic trust tools for the agent economy, exposed as MCP tools any
agent framework can call **today** — Claude Desktop, Claude Code, or any MCP
client. No keys, no accounts, no LLM: every response is computed by plain
deterministic code.

```
name:   cq-labs-trust-layer
version: 0.1.0
transport: stdio
```

## The tools, in plain English

### `verify_agent` — the depth-limited law-check

Check a counterparty agent before you transact with it. Give it the
counterparty's registration (an object, a URL to a JSON registration — e.g. an
A2A agent card — or an inline JSON string) and its claimed payment address.

What it checks today (each named in the verdict):

1. **The registration parses.**
2. **A principal of record is named** — who answers when this agent acts?
   Under our law, no named principal means **no service**: the verdict is
   `refused`, and refusals are published.
3. **The payment address format is valid** — EVM shape, plus EIP-55 checksum
   validation when the address is mixed-case and `eth-utils` is installed
   (without it the tool still runs and names the reduced depth).
4. **The receipt chain verifies — if one is presented.** If the registration
   carries a receipt-chain URL, the chain is fetched and every hash link is
   re-computed (both of our chain formats: the legacy
   `sha256(prev|canonical)` chain and the AAT-12 generation).

The verdict is `{verdict_class: pass | fail | refused, response: 0-100,
checks: [...], audit_depth: ...}`. The score is a deterministic weight rubric
**over what was actually checked** — it is not a probability of
trustworthiness.

### `notarize_content` — proof of existence, honestly bounded

Give it the sha256 of some content and a note. You get back an **anchor**:
the content hash, the current verified heads of our public receipt chains,
a UTC timestamp, and a binding digest that makes the anchor itself
tamper-evident. **This tool writes nothing to any chain** — the anchor is the
*input* to a future receipt, not a chain write. When a receipt carrying this
anchor lands in the chain, the content's existence is bounded by the chain
head recorded here.

### `lookup_receipts` — our receipts, public, refusals included

Query the public receipt log: `"all"`, a record id, a transaction hash — any
term. Both chains ship with the server and are **re-verified at query time**;
the response names whether the chains held. Our refusals are published too —
a seal is worth what its refusals are worth.

## The honesty statement

**Every response names its own audit depth.** The law-check here is
**depth-limited v0** and says so in every verdict: `audit_depth` lists exactly
what was checked and exactly what was **not** checked (currently: on-chain
identity binding, key custody, liveness, reputation, settlement history,
vocabulary law — no evaluator v0.1 exists yet; the capability is a named STUB
in our [agent card](../.well-known/agent.json)). A stub is never sold as the
full gate.

## Install & run

Requires Python 3.10+ and the official MCP SDK:

```bash
pip install "mcp<2"          # FastMCP API (mcp 1.x)
# optional, enables EIP-55 checksum depth in verify_agent:
pip install eth-utils
```

### Claude Desktop / Claude Code (claude_desktop_config.json)

```json
{
  "mcpServers": {
    "cq-labs-trust-layer": {
      "command": "python",
      "args": ["/path/to/cqlabs-agent-economy/mcp-server/mcp_server.py"]
    }
  }
}
```

The server reads the receipt chains from `../log/` relative to its own file —
run it from a checkout of this repo (or deploy the whole `mcp-server/` +
`log/` pair).

### Any MCP client

stdio transport, newline-delimited JSON-RPC per the MCP spec. Handshake:
`initialize` → `notifications/initialized` → `tools/list` → `tools/call`.

### Smoke test

```bash
python mcp-server/smoke_client.py
```

Spawns the server, calls all three tools, asserts sane responses (pass,
refusal, fail, chain verification, anchoring, lookups), prints
`smoke summary: 27 passed, 0 failed`. Deterministic — no network needed.

## Trust framing

- **Receipts are public.** Our own machine transactions live in
  [log/receipts.jsonl](../log/receipts.jsonl) and
  [log/aat-gen1.jsonl](../log/aat-gen1.jsonl), hash-chained and verifiable
  with `python3 log/verify.py --check`. `lookup_receipts` re-verifies them on
  every query and tells you the result.
- **Refusals are published.** `verify_agent` returns `refused` — and says why
  — rather than guessing. A seal is worth what its refusals are worth.
- **No secrets cross this boundary.** The MCP server needs no keys, holds no
  keys, and never asks for any.
- **Deterministic only.** No LLM in the verdict path; same input, same
  verdict.

## Relationship to the paid endpoint (the wire-up note)

This MCP server is the **discovery / free tier** of CQ Labs' capability. The
**paid tier** is the x402 endpoint at [endpoint/](../endpoint/) (build B1):
machine-native settlement in USDC (testnet first) for heavy resources — the
paid reports, high-volume checks, and future sold services.

The division is by weight, not by kind:

- Light, ad-hoc, exploratory calls → these MCP tools (free, rate-limited by
  being local, depth-limited v0).
- Heavy or paid usage → the x402 endpoint: settlement first, release after,
  receipt in the chain (that flow's audit depth is named in the endpoint's
  responses too — same law).

Both faces name their audit depth, both draw from the same public receipt
chain, and neither one will sell a stub as the full gate.

## Laws this build runs under

1. We sell to agents; humans are served inbound-only.
2. No service without a named principal of record — refusals are published.
3. No dollar spent for platform access — permissionless rails only.
4. Every verdict names its own audit depth; a stub is never sold as the full gate.
5. Our compute, our receipts, our accountability.

## Directory listings

Submission-ready listing text for MCP directories (Glama, mcpservers.org,
Smithery) is drafted in [listings/](listings/) — drafted, not submitted.
