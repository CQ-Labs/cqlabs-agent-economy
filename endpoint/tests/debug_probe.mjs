// debug probe — returns the first-payment trace as data (for node_repl)
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
const WORKER_URL = new URL("../worker.js", import.meta.url).href;

export async function probe() {
  const fixtures = JSON.parse(readFileSync(join(HERE, "payment_fixtures.json"), "utf-8"));
  const registry = new Map(Object.entries(fixtures.receipts).map(([k, v]) => [k.toLowerCase(), v]));
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const body = JSON.parse(init.body);
    const r = registry.get(String(body.params[0]).toLowerCase());
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: r || null }), { status: 200, headers: { "Content-Type": "application/json" } });
  };
  try {
    const mod = await import(WORKER_URL);
    const kvMap = new Map();
    const kv = { async get(k) { return kvMap.has(k) ? kvMap.get(k) : null; }, async put(k, v, o) { kvMap.set(k, v); }, async delete(k) { kvMap.delete(k); } };
    const env = { NETWORK: "base-sepolia", CHAIN_ID: "84532", RPC_URL: "https://stub.invalid", USDC_ADDRESS: fixtures.usdc, PAY_TO: fixtures.pay_to, MAX_AMOUNT_REQUIRED: String(fixtures.price_raw), PRICE_USD: "1.50", RESOURCE: "https://agents.cqlabs.co/report", AAT_TAIL_GENERATION: "cqlabs-aat-gen3", AAT_TAIL_HASH: null, STATE: kv };
    const S = fixtures.scenarios.happy;
    const hdr = Buffer.from(JSON.stringify({ x402Version: 1, scheme: "exact", network: "base-sepolia", payload: { signature: S.signature, authorization: S.authorization, txHash: S.txHash } })).toString("base64");
    const res = await mod.default.fetch(new Request("https://worker.test/report", { method: "GET", headers: { "X-PAYMENT": hdr } }), env);
    const bodyText = await res.text();
    const kvDump = Object.fromEntries([...kvMap].map(([k, v]) => [k, String(v).slice(0, 400)]));
    let receipt = null;
    try { receipt = JSON.parse(res.headers.get("X-PAYMENT-RESPONSE") || "null"); } catch {}
    return { status: res.status, contentType: res.headers.get("content-type"), receiptAat: receipt?.aat ?? null, kvDump, bodyHead: bodyText.slice(0, 400) };
  } finally {
    globalThis.fetch = realFetch;
  }
}
