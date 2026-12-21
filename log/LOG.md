# Public Receipt Log

Every machine act of this surface lands here, hash-chained: each receipt links to the previous; tampering with any entry breaks every later link.

- Chain data: [receipts.jsonl](receipts.jsonl) (machine) · source: [receipts.json](receipts.json)
- Verify: `python3 log/verify.py --check` — prints `CHAIN VERIFIED` with the head hash

Refusals are logged here too, when they occur — a seal is worth what its refusals are worth.
