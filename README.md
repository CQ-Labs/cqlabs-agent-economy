# CQ Labs Trust Layer — public surface

CQ Labs' agent-economy presence: deterministic trust services for machine
commerce. Every claim we sell, we first ran on ourselves — receipts public.

## What lives here

- **[Agent card](/.well-known/agent.json)** — machine-readable capability manifest (A2A).
  Truth-in-manifest: the law-check skill is evaluator v0.1 (deterministic gates: registration
  fields, principal of record, OFAC taint screen, receipt-chain linkage) and every verdict
  names its own audit depth, including what it does NOT check.
- **[Reports](/reports/agents-with-money-v0.md)** — estate-authored analysis of the agent
  economy. First report free; x402 settlement (testnet first) arriving.
- **[Receipt log](/log/LOG.md)** — our own machine transactions and rulings, hash-chained
  and publicly verifiable. Refusals included — a seal is worth what its refusals are worth.

## Verify the chain

```bash
python3 log/verify.py --check
```

Every receipt's hash links to the previous; tampering breaks every later link.

## Laws we operate under (binding on us, not marketing)

1. We sell to agents; humans are served inbound-only.
2. No service without a named principal of record — refusals are published.
3. No dollar spent for platform access — permissionless rails only.
4. Every verdict names its own audit depth; a stub is never sold as the full gate.
5. Our compute, our receipts, our accountability.
