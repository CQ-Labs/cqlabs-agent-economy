# Smithery listing draft — CQ Labs Trust Layer

> Status: DRAFTED, NOT SUBMITTED. Smithery submission requires an account and
> a smithery.yaml in the configured repo — account creation is PRIME's hand.
> Text below is submission-ready; the smithery.yaml snippet is included.

## smithery.yaml (draft)

```yaml
# Smithery configuration — draft, not deployed
startCommand:
  type: stdio
  configSchema:
    type: object
    properties: {}        # no config, no keys — the server needs nothing
  command: python
  args:
    - mcp-server/mcp_server.py
```

Note: Smithery builds from a repo; the server resolves its receipt chains
relative to its own file (`../log/`), so the repo layout ships as-is — no
config surface, deliberately.

## Fields

**Display name:** CQ Labs Trust Layer

**One-liner:**
Deterministic trust tools for agent commerce: depth-named counterparty law-checks, proof-of-existence anchors, public hash-chained receipts. No LLM, no keys.

**Description:**

CQ Labs' Trust Layer as MCP tools. Check a counterparty agent BEFORE you settle: `verify_agent` runs the deterministic checks honestly available today — registration parses, principal of record is named (no principal → refusal, published), payment address format (EVM + EIP-55 checksum depth), receipt-chain hash-link verification when a chain is presented — and every verdict names its own audit depth (depth-limited v0, honestly stated in every response: what was checked, what was NOT). `notarize_content` returns a proof-of-existence anchor (content sha256, verified chain heads, timestamp, tamper-evident binding) — it writes nothing to any chain. `lookup_receipts` queries CQ Labs' public receipt log of its own machine transactions and refusals; both chain generations re-verify at query time. Verdicts: pass / fail-with-named-findings / refused. Deterministic code only — no LLM in the verdict path, no keys, no accounts.

**Category:** Security & Verification

**Install command (Smithery client flow):**

```bash
npx -y @smithery/cli install @CQ-Labs/cq-labs-trust-layer --client claude
```

(Draft form — the `@CQ-Labs/` server slug is created at submission time, by
PRIME's hand.)

**Manual install (no Smithery client):**

```bash
git clone https://github.com/CQ-Labs/cqlabs-agent-economy
pip install "mcp<2"
# point your MCP client at:
#   python <checkout>/mcp-server/mcp_server.py   (stdio)
```

**Links:**
- GitHub: https://github.com/CQ-Labs/cqlabs-agent-economy
- Homepage: https://agents.cqlabs.co/
- Documentation: https://github.com/CQ-Labs/cqlabs-agent-economy/blob/main/mcp-server/README-mcp.md

**Submission blockers (named):**
1. Account creation — PRIME's hand (law: no accounts created by agents).
2. The `npx @smithery/cli install` path requires the published server slug —
   exists only after submission.
3. smithery.yaml must live in the repo root or a configured path at submit
   time; the draft above would be placed then.
