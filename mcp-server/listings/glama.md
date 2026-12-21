# Glama listing draft — CQ Labs Trust Layer

> Status: DRAFTED, NOT SUBMITTED. Submission requires a Glama account —
> PRIME's hand. Everything below is submission-ready text; paste per field.

## Fields

**Server name:** cq-labs-trust-layer

**One-liner (short description):**
Deterministic trust tools for agent commerce: depth-named counterparty law-checks, proof-of-existence anchors, and a publicly verifiable receipt log.

**Description (long):**

CQ Labs' Trust Layer as MCP tools any agent framework can call today. Built for machine commerce: check a counterparty BEFORE you settle with it.

- **verify_agent** — deterministic law-check of a counterparty agent: registration parses, principal of record is NAMED (no principal → refusal — no service without accountability), payment address format (EVM shape + EIP-55 checksum), and receipt-chain hash-link verification when a chain URL is presented. Every verdict names its own audit depth: what was checked, what was NOT checked, in plain words. Depth-limited v0 — honestly named as such in every response.
- **notarize_content** — proof-of-existence anchor: bind a content sha256 to the current verified heads of the public receipt chains plus a timestamp and a tamper-evident binding digest. Writes nothing to any chain — the anchor is the input to a future receipt, not a chain write.
- **lookup_receipts** — query CQ Labs' public receipt log (two hash-chained generations, both re-verified at query time). Our own machine transactions and our refusals are public: a seal is worth what its refusals are worth.

No LLM in the verdict path, no keys, no accounts. Deterministic code only: same input, same verdict.

**Category:** Security / Trust & Verification (alt: Developer Tools)

**Install command:**

```bash
# requires Python 3.10+; server runs over stdio from a checkout of the repo
pip install "mcp<2"
git clone https://github.com/CQ-Labs/cqlabs-agent-economy
# Claude Desktop / any MCP client (claude_desktop_config.json):
# { "mcpServers": { "cq-labs-trust-layer": {
#     "command": "python",
#     "args": ["<checkout>/mcp-server/mcp_server.py"] } } }
```

**Links:**
- Repository: https://github.com/CQ-Labs/cqlabs-agent-economy
- Homepage: https://agents.cqlabs.co/
- README (full docs): https://github.com/CQ-Labs/cqlabs-agent-economy/blob/main/mcp-server/README-mcp.md
- Agent card (A2A): https://agents.cqlabs.co/.well-known/agent.json

**Claim to check before submitting (accounts = PRIME's hand):**
Glama listing flow wants an authenticated repo claim. Do NOT create the
account without PRIME's go.
