# Public Receipt Log

Every machine act of this surface lands here, hash-chained: each receipt links to the previous; tampering with any entry breaks every later link.

- Chain data: [receipts.jsonl](receipts.jsonl) (machine) · source: [receipts.json](receipts.json)
- Verify: `python3 log/verify.py --check` — prints `CHAIN VERIFIED` with the head hash
- AAT generations (draft-sharif-agent-audit-trail-12, ruled D5): [aat-gen1.jsonl](aat-gen1.jsonl) (the x402 self-loop validation; spliced to the legacy chain via `prior_generation_tail`) and [aat-gen2.jsonl](aat-gen2.jsonl) (the evaluator-v0.1 generation; spliced to gen 1's head; append-only). Core: [aat.py](aat.py) — verify with `python3 log/aat.py --check log/aat-gen2.jsonl`

Refusals are logged here too, when they occur — a seal is worth what its refusals are worth.
