# endpoint/data/ — screened-list snapshots

- `ofac_digital_currency_addresses.json` — the OFAC SDN digital-currency
  address snapshot the taint gate screens against. Stamped: `fetched_at`,
  `list_version`, `source_url`. Refresh with:

  ```bash
  python -I endpoint/taint_gate.py --refresh
  ```

  (refresh re-fetches the OFAC SLS export, re-stamps the file, re-attempts the
  delta files and names their status honestly). Committed so screening works
  offline and deterministically; staleness is NAMED whenever the cache is used.

- `ofac_snapshot.generated.js` — GENERATED (do not edit): the same snapshot
  embedded into `worker.js` for the Cloudflare package. Provenance header in
  the file. Deploy-time freshness law: redeploy to refresh the Worker's
  embedded list.

The delta files (`sdn_update.csv` family) are NOT published on the OFAC
Sanctions List Service exports API (probed 2026-12-22 — every filename variant
returns File Not Found); the full-list snapshot supersedes deltas and the
attempt is re-made on every refresh.
