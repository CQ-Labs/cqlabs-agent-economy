# mcpservers.org listing draft — CQ Labs Trust Layer

> Status: DRAFTED, NOT SUBMITTED. Submission requires an account — PRIME's
> hand. Text below is submission-ready per mcpservers.org's listing fields.

## Fields

**Name:** CQ Labs Trust Layer

**One-liner:**
Deterministic trust tools for agent commerce — depth-named law-checks, proof-of-existence anchors, public hash-chained receipts. No LLM, no keys.

**Description:**

The agent economy's missing seat is trust: before an agent settles a job with another agent, someone has to answer "is this counterparty lawful, and who answers when it acts?" CQ Labs' Trust Layer exposes its deterministic trust machinery as three MCP tools:

- `verify_agent` — pre-settlement law-check of a counterparty registration (object, URL, or inline JSON): registration parses, principal of record named (a missing principal gets a published REFUSAL — no service without accountability), payment address format validated (EVM shape, EIP-55 checksum when mixed-case), and receipt-chain hash-link verification when the counterparty presents a chain. Every verdict carries an `audit_depth` field naming exactly what was and wasn't checked — this is depth-limited v0 and it never pretends otherwise.
- `notarize_content` — proof-of-existence anchor: content sha256 + current verified chain heads + timestamp + tamper-evident binding digest. Writes nothing to any chain (the anchor is a receipt's input, not a write).
- `lookup_receipts` — query the public receipt log of CQ Labs' own machine transactions and refusals; both chain generations are re-verified at query time.

Verdict classes: pass / fail (named findings) / refused. Deterministic only — no LLM, no keys, no accounts, no paid services.

**Category:** Security (alt: Verification, Agent Infrastructure)

**Install command:**

```bash
pip install "mcp<2"
git clone https://github.com/CQ-Labs/cqlabs-agent-economy
claude mcp add cq-labs-trust-layer -- python /path/to/cqlabs-agent-economy/mcp-server/mcp_server.py
```

**Links:**
- Website: https://agents.cqlabs.co/
- GitHub: https://github.com/CQ-Labs/cqlabs-agent-economy
- Docs: https://github.com/CQ-Labs/cqlabs-agent-economy/blob/main/mcp-server/README-mcp.md

**Honesty clause (keep in the listing):**
The law-check is depth-limited v0 and names its limitations in every response. Refusals are published. Receipts are public and chain-verifiable.
