// Repo-local shim for Node runs (worker.test.js / tests/mainnet_battery.mjs).
// The real generated file lives at data/ofac_snapshot.generated.js; the
// Cloudflare deploy flattens the module graph, which is why worker.js imports
// "./ofac_snapshot.generated.js". Provenance: data/ofac_digital_currency_addresses.json.
export { OFAC_SNAPSHOT } from "./data/ofac_snapshot.generated.js";
