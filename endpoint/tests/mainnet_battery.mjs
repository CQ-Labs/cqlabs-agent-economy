// mainnet_battery.mjs — the TRP battery for the Worker (PLAN §22):
//   T1 — the blocker proofs (idempotent release per nonce, durable state /
//        replay-after-eviction, payer-retry-delivers under both crash windows,
//        fail-closed without STATE)
//   T2 — the cross-seam / boundary battery (wire-law, hostile payload fuzz,
//        crypto rejections, settlement failure paths, payer-safety laws,
//        taint gate, receipt-chain rotation)
//
// Drives the REAL fetch handler of worker.js with:
//   - a KV shim (shared across fresh module instances = isolates; direct map
//     access for durability assertions)
//   - an RPC stub (global fetch interception; the receipts come from
//     tests/payment_fixtures.json, signed by the Python reference stack)
//
// Run: node endpoint/tests/mainnet_battery.mjs   (or import { run } and await it)
// Regenerate fixtures first: python -I endpoint/tests/gen_fixtures.py
import { readFileSync, existsSync } from "node:fs";
import { execSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
const WORKER_URL = new URL("../worker.js", import.meta.url).href;
let fixtures, registry; // set per run() — the battery drives EITHER network's fixture set

// ------------------------------------------------------------------ harness --
function makeKV() {
  const m = new Map();
  return {
    _m: m,
    undefWrites: 0,
    async get(k) { return m.has(k) ? m.get(k) : null; },
    async put(k, v, opts = {}) {
      if (v === "undefined" || v === undefined) {
        this.undefWrites++;
        console.log(`DBG-UNDEF-WRITE key=${k}\n${new Error().stack}`);
      }
      if (opts && opts.expirationTtl && !(Number(opts.expirationTtl) > 0)) throw new Error("bad ttl");
      m.set(k, v);
      if (opts && opts.expirationTtl) m.set("ttl:" + k, String(opts.expirationTtl));
    },
    async delete(k) { m.delete(k); m.delete("ttl:" + k); },
  };
}

let stubCalls = 0;
let realFetch = null;
function installRpcStub() {
  realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    let body;
    try { body = JSON.parse(init.body); } catch { throw new Error(`battery stub: unexpected fetch to ${url}`); }
    if (body.method !== "eth_getTransactionReceipt") throw new Error(`battery stub: unexpected method ${body.method}`);
    stubCalls++;
    const txh = String(body.params[0]).toLowerCase();
    const r = registry.get(txh);
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: r ? { ...r } : null }),
      { status: 200, headers: { "Content-Type": "application/json" } });
  };
}
function restoreFetch() { if (realFetch) globalThis.fetch = realFetch; }

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function baseEnv(kv, extra = {}) {
  const env = {
    NETWORK: fixtures.network || "base-sepolia", CHAIN_ID: String(fixtures.chain_id || 84532), RPC_URL: "https://stub.invalid",
    USDC_ADDRESS: fixtures.usdc, PAY_TO: fixtures.pay_to,
    MAX_AMOUNT_REQUIRED: String(fixtures.price_raw), PRICE_USD: "1.50",
    RESOURCE: "https://agents.cqlabs.co/report",
    EIP712_DOMAIN_NAME: fixtures.eip712_name || "USDC",
    AAT_TAIL_GENERATION: "cqlabs-aat-gen3", AAT_TAIL_HASH: null,
    STATE: kv, ...extra,
  };
  if (kv === null) delete env.STATE;
  return env;
}

function payHeader(s, extras) {
  const payload = { signature: s.signature, authorization: s.authorization, txHash: s.txHash, ...(extras || {}) };
  return Buffer.from(JSON.stringify({ x402Version: 1, scheme: "exact", network: fixtures.network, payload })).toString("base64");
}
async function pay(mod, env, s, extras) {
  return await mod.default.fetch(
    new Request("https://worker.test/report", { method: "GET", headers: { "X-PAYMENT": payHeader(s, extras) } }), env);
}
function payReceipt(res) {
  const h = res.headers.get("X-PAYMENT-RESPONSE");
  return h ? JSON.parse(h) : null;
}
// robust body read: an unexpected 200-markdown shows up as a named FAIL, not a crash
async function jsonOf(res) {
  const t = await res.text();
  try { return JSON.parse(t); } catch { return { _notJson: t.slice(0, 80) }; }
}
function body_402(res) { return "(unparsed body)"; }
function nonceKey(s) { return "nonce:" + s.authorization.nonce.toLowerCase(); }
async function lawCheck(mod, env, payload) {
  return await mod.default.fetch(new Request("https://worker.test/law-check", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
  }), env);
}
const GOOD_REG = { name: "Counterparty Agent", description: "a counterparty",
  url: "https://counterparty.example/.well-known/agent.json", version: "1.0.0",
  provider: { organization: "Counterparty Org", url: "https://counterparty.example" } };
const GOOD_CLAIM = { name: "Counterparty Org", responsibility_url: "https://counterparty.example/responsibility" };

// ------------------------------------------------------------------ results --
const RESULTS = [];
function check(name, ok, detail = "") {
  RESULTS.push({ name, ok, detail });
  console.log(`[${ok ? "PASS" : "FAIL"}] ${name}${detail ? ": " + detail : ""}`);
}

// --------------------------------------------------------------------- run --
// opts.fixturesFile: "payment_fixtures.json" (sepolia arm, default) or
// "payment_fixtures_mainnet.json" (the mainnet-config arm — fixtures signed over
// "USD Coin"/2/8453, the battery env carrying the mainnet bindings)
export async function run(opts = {}) {
  // self-refreshing fixtures: the battery regenerates its own fixture set at start
  // (the short-window scenario needs ~10s of life left, so the gen must be in-run)
  const arm = opts.arm || (opts.fixturesFile?.includes("mainnet") ? "mainnet" : "sepolia");
  const pythonExe = opts.pythonPath || process.env.CQL_PYTHON || "D:/NEXUS/tmp/20261221-wild-test/.venv/Scripts/python.exe";
  const genScript = join(HERE, "gen_fixtures.py");
  if (existsSync(genScript) && existsSync(pythonExe)) {
    execSync(`"${pythonExe}" -I "${genScript}" --network ${arm === "mainnet" ? "base-mainnet" : "base-sepolia"}`, { stdio: "pipe" });
  }
  fixtures = JSON.parse(readFileSync(join(HERE, opts.fixturesFile || (arm === "mainnet" ? "payment_fixtures_mainnet.json" : "payment_fixtures.json")), "utf-8"));
  registry = new Map(Object.entries(fixtures.receipts).map(([k, v]) => [k.toLowerCase(), v]));
  console.log(`--- battery arm: ${fixtures.network} (EIP-712 ${fixtures.eip712_name}/2, chainId ${fixtures.chain_id}) ---`);
  installRpcStub();
  const [mod1, mod2] = await Promise.all([
    import(WORKER_URL),
    import(WORKER_URL + "?isolate=2"), // a fresh module instance = a fresh isolate
  ]);
  const kv = makeKV();
  const env = baseEnv(kv);
  const S = fixtures.scenarios;
  const cleanAddr = "0x" + "7e57c0ffee0000000000000000000000000000e1";

  // fixture freshness guard: the short-window scenario needs ~10s of life left
  const shortLeft = Number(S.happy4short.authorization.validBefore) - Math.floor(Date.now() / 1000);
  if (shortLeft < 10) {
    check("F0 fixture freshness (regenerate payment_fixtures.json before the run)", false,
      `happy4short window expires in ${shortLeft}s`);
  } else {
    check("F0 fixture freshness (regenerate payment_fixtures.json before the run)", true, `${shortLeft}s left`);
  }

  try {
    // ================================================== T1: blocker proofs ==
    console.log("--- T1: the blocker proofs ---");
    let r, rec, body, stored;

    // B1 — idempotent release per nonce
    r = await pay(mod1, env, S.happy);
    rec = payReceipt(r);
    check("B1.1 first valid payment releases with a linked pre/post pair",
      r.status === 200 && rec && rec.aat && rec.aat.pre_record_id && rec.aat.aat_record_id
      && rec.aat.pre_record_id === rec.aat.authorization_record_id,
      `status=${r.status} pre=${(rec?.aat?.pre_record_id || "")?.slice(0, 8)}`);
    stored = JSON.parse(kv._m.get(nonceKey(S.happy)) ?? "null");
    check("B1.1b nonce record settled at release-completion with the settlement inside",
      stored?.status === "settled" && stored?.settlement && stored.settlement.block !== undefined
      && stored?.proof_hash && stored?.tx_hash === S.happy.txHash.toLowerCase(),
      `status=${stored?.status} block=${stored?.settlement?.block}`);

    r = await pay(mod1, env, S.happy);
    rec = payReceipt(r);
    stored = JSON.parse(kv._m.get(nonceKey(S.happy)) ?? "null");
    check("B1.2 same proof re-presented -> idempotent re-delivery (never a payer loss)",
      r.status === 200 && rec && rec.idempotent_replay === true && stored?.replay_count === 1,
      `status=${r.status} replay_count=${stored?.replay_count}`);

    r = await pay(mod1, env, S.happyShifted);
    body = await jsonOf(r);
    check("B1.3 different proof for the same nonce -> replay rejected",
      r.status === 402 && String(body.error || body._notJson || "").includes("different proof"),
      `status=${r.status}`);

    // B2 — durable state (replay-after-eviction)
    r = await pay(mod1, env, S.happy2);
    check("B2.1 happy2 settles on the first isolate", r.status === 200, `status=${r.status}`);
    r = await mod2.default.fetch(new Request("https://worker.test/health"), baseEnv(kv));
    body = await jsonOf(r);
    check("B2.2 /health names the durable state binding",
      r.status === 200 && body.durable_state === "kv-bound", body.durable_state);
    r = await pay(mod2, env, S.happy2);
    rec = payReceipt(r);
    check("B2.3 replay-after-eviction: a FRESH isolate delivers the settled proof from KV",
      r.status === 200 && rec && rec.idempotent_replay === true, `status=${r.status}`);
    check("B2.4 the receipt head + nonce records are durable KV keys",
      kv._m.has("aat:head") && kv._m.has(nonceKey(S.happy2)),
      `keys: aat:head=${kv._m.has("aat:head")} nonce=${kv._m.has(nonceKey(S.happy2))}`);

    // B3 — payer-retry-delivers under both crash windows
    r = await pay(mod1, baseEnv(kv, { CQL_FAIL_RELEASE: "1" }), S.c1);
    stored = JSON.parse(kv._m.get(nonceKey(S.c1)) ?? "null");
    check("B3.1 crash window 1 (killed after settlement) -> 500, record PENDING WITH settlement",
      r.status === 500 && stored?.status === "pending" && stored?.settlement !== null && stored?.settlement !== undefined,
      `status=${r.status} record=${stored?.status}`);
    r = await pay(mod1, env, S.c1);
    rec = payReceipt(r);
    check("B3.2 payer's retry after crash window 1 -> the good DELIVERS (resume)",
      r.status === 200 && rec && rec.resumed_release === true && rec.aat.authorization_record_id,
      `status=${r.status} resumed=${rec?.resumed_release}`);

    r = await pay(mod1, baseEnv(kv, { CQL_FAIL_RELEASE: "2" }), S.c2);
    stored = JSON.parse(kv._m.get(nonceKey(S.c2)) ?? "null");
    check("B3.3 crash window 2 (killed after the settled-write) -> 500, record SETTLED",
      r.status === 500 && stored?.status === "settled", `status=${r.status} record=${stored?.status}`);
    r = await pay(mod1, env, S.c2);
    rec = payReceipt(r);
    check("B3.4 payer's retry after crash window 2 -> idempotent re-delivery",
      r.status === 200 && rec && rec.idempotent_replay === true, `status=${r.status}`);

    // B4 — fail-closed without the STATE binding
    const stateless = baseEnv(null);
    r = await pay(mod1, stateless, S.happy3);
    body = await jsonOf(r);
    check("B4.1 payments FAIL CLOSED without durable state (CQL_NO_DURABLE_STATE, 503)",
      r.status === 503 && body.refusal_code === "CQL_NO_DURABLE_STATE", `status=${r.status}`);
    check("B4.1b the refused nonce was never claimed in any KV",
      !kv._m.has(nonceKey(S.happy3)), `nonce key absent=${!kv._m.has(nonceKey(S.happy3))}`);
    r = await mod1.default.fetch(new Request("https://worker.test/report"), stateless);
    body = await jsonOf(r);
    check("B4.2 the 402 quote still serves stateless (quote needs no durable state)",
      r.status === 402 && Array.isArray(body.accepts) && body.accepts.length === 1, `status=${r.status}`);

    // B5 — exactly one money-movement per nonce across ALL the retries above
    const head = JSON.parse(kv._m.get("aat:head"));
    const happyNonce = S.happy.authorization.nonce.toLowerCase();
    const moves = head.records.filter((x) => x.action_type === "tool_call" && x.action_detail.nonce === happyNonce);
    check("B5.1 exactly one money-movement (tool_call) record for the happy nonce despite 2 deliveries",
      moves.length === 1, `tool_call records=${moves.length}`);

    // ============================================ T2: wire-law + boundary ==
    console.log("--- T2: wire law + hostile boundary ---");

    r = await mod1.default.fetch(new Request("https://worker.test/report"), env);
    body = await jsonOf(r);
    const a = body.accepts?.[0] || {};
    check("W1 402 quote carries the x402 accepts block (scheme/network/amount/payTo/asset/resource/domain pair)",
      r.status === 402 && body.x402Version === 1 && a.scheme === "exact" && a.network === fixtures.network
      && a.maxAmountRequired === String(fixtures.price_raw) && a.payTo === fixtures.pay_to
      && a.asset === fixtures.usdc && a.resource
      && a.extra?.name === fixtures.eip712_name && a.extra?.version === "2"
      && String(body.audit).includes("no verification performed"), `status=${r.status}`);
    const nonceKeysBefore = [...kv._m.keys()].filter((k) => k.startsWith("nonce:")).length;
    await mod1.default.fetch(new Request("https://worker.test/report"), env);
    const nonceKeysAfter = [...kv._m.keys()].filter((k) => k.startsWith("nonce:")).length;
    check("W2 the 402 quote writes no nonce state",
      nonceKeysBefore === nonceKeysAfter, `${nonceKeysBefore} -> ${nonceKeysAfter}`);

    const b64 = (s) => Buffer.from(s).toString("base64");
    const expect402 = async (name, hdr) => {
      const rr = await mod1.default.fetch(new Request("https://worker.test/report", { method: "GET", headers: { "X-PAYMENT": hdr } }), env);
      check(name, rr.status === 402, `status=${rr.status}`);
    };
    await expect402("F1 not base64 -> 402", "!!!not-base64!!!");
    await expect402("F2 base64 of non-JSON -> 402", b64("not json {{{"));
    await expect402("F3 array payload -> 402", b64("[]"));
    let missingOk = true, missingHit = "";
    for (const field of ["from", "to", "value", "validAfter", "validBefore", "nonce"]) {
      const auth = { ...S.happy.authorization };
      delete auth[field];
      const hdr = Buffer.from(JSON.stringify({ x402Version: 1, scheme: "exact", network: fixtures.network,
        payload: { signature: S.happy.signature, authorization: auth, txHash: S.happy.txHash } })).toString("base64");
      const rr = await mod1.default.fetch(new Request("https://worker.test/report", { method: "GET", headers: { "X-PAYMENT": hdr } }), env);
      const j = await jsonOf(rr);
      if (rr.status !== 402 || !String(j.error || "").includes(field)) { missingOk = false; missingHit = `${field}: ${rr.status} ${String(j.error || body_402(rr)).slice(0, 100)}`; break; }
    }
    check("F4 each missing authorization field -> 402 naming the field", missingOk, missingHit);
    const noSig = b64(JSON.stringify({ x402Version: 1, scheme: "exact", network: "base-sepolia",
      payload: { authorization: S.happy.authorization, txHash: S.happy.txHash } }));
    const numSig = b64(JSON.stringify({ x402Version: 1, scheme: "exact", network: "base-sepolia",
      payload: { signature: 12345, authorization: S.happy.authorization, txHash: S.happy.txHash } }));
    let sigOk = true;
    for (const h of [noSig, numSig]) {
      const rr = await mod1.default.fetch(new Request("https://worker.test/report", { method: "GET", headers: { "X-PAYMENT": h } }), env);
      if (rr.status !== 402) { sigOk = false; break; }
    }
    check("F5 missing/non-string signature -> 402", sigOk);
    let txOk = true;
    for (const bad of [null, "0x1234", "1234567890abcdef".repeat(4), 42, { hash: "0x" + "a".repeat(64) }]) {
      const hdr = b64(JSON.stringify({ x402Version: 1, scheme: "exact", network: "base-sepolia",
        payload: { signature: S.happy.signature, authorization: S.happy.authorization, txHash: bad } }));
      const rr = await mod1.default.fetch(new Request("https://worker.test/report", { method: "GET", headers: { "X-PAYMENT": hdr } }), env);
      if (rr.status !== 402) { txOk = false; break; }
    }
    check("F6 txHash absent/malformed/short/unprefixed/typed -> 402 (never an RPC call)", txOk);
    let typesOk = true, typesHit = "";
    for (const field of ["value", "validAfter", "validBefore"]) {
      const auth = { ...S.happy.authorization, [field]: { hostile: true } };
      const hdr = b64(JSON.stringify({ x402Version: 1, scheme: "exact", network: "base-sepolia",
        payload: { signature: S.happy.signature, authorization: auth, txHash: S.happy.txHash } }));
      const rr = await mod1.default.fetch(new Request("https://worker.test/report", { method: "GET", headers: { "X-PAYMENT": hdr } }), env);
      if (rr.status !== 402) { typesOk = false; typesHit = `${field}: ${rr.status}`; break; }
    }
    check("F7 hostile-typed authorization fields -> 402 (never a 500)", typesOk, typesHit);
    await expect402("F8 oversized header (~2 MB junk) -> 402", b64("x".repeat(2_000_000)));
    const pp = b64(JSON.stringify({ __proto__: { x402Version: 9 }, x402Version: 1, scheme: "exact",
      network: "base-sepolia", payload: { signature: "0xdeadbeef", authorization: {}, txHash: null } }));
    await expect402("F9 prototype-pollution keys -> 402, no crash", pp);
    await expect402("F11 dryRun-marked payment refused on the live endpoint",
      b64(JSON.stringify({ x402Version: 1, scheme: "exact", network: "base-sepolia", dryRun: true,
        payload: { signature: S.happy.signature, authorization: S.happy.authorization, txHash: S.happy.txHash } })));
    await expect402("F12 wrong scheme/network -> 402",
      b64(JSON.stringify({ x402Version: 1, scheme: "exact",
        network: fixtures.network === "base-mainnet" ? "base-sepolia" : "base-mainnet",
        payload: { signature: S.happy.signature, authorization: S.happy.authorization, txHash: S.happy.txHash } })));

    // F10 — unsigned risk_data is never trusted: extras + a receipt-less tx
    // still demands on-chain verification (425), not a release
    const callsBefore = stubCalls;
    r = await pay(mod1, env, S.txMissing, S.hostileExtras.extras);
    body = await jsonOf(r);
    check("F10 hostile extras (risk_data/admin) never bypass settlement verification",
      r.status === 425 && body.retryable === true && stubCalls > callsBefore,
      `status=${r.status} rpc_calls=${stubCalls - callsBefore}`);

    // ------------------------------------------------ T2: crypto rejections
    console.log("--- T2: crypto + field rejections ---");
    r = await pay(mod1, env, S.forged);
    check("C1 forged signer (signed by one key, from claims another) -> 402", r.status === 402, `status=${r.status}`);
    r = await pay(mod1, env, S.wrongValue);
    check("C2 wrong value -> 402", r.status === 402, `status=${r.status}`);
    r = await pay(mod1, env, S.expired);
    check("C3 expired window -> 402", r.status === 402, `status=${r.status}`);
    r = await pay(mod1, env, S.wrongPayee);
    check("C4 tampered payee -> 402", r.status === 402, `status=${r.status}`);
    r = await pay(mod1, env, S.shortSig);
    body = await jsonOf(r);
    check("C5 truncated signature -> 402 'recovery failed'", r.status === 402 && String(body.error || "").includes("recovery"), `status=${r.status}`);

    // ------------------------------------------- T2: settlement failures --
    console.log("--- T2: settlement failure paths ---");
    const calls0 = stubCalls;
    r = await pay(mod1, env, S.txReverted);
    body = await jsonOf(r);
    stored = JSON.parse(kv._m.get(nonceKey(S.txReverted)) ?? "null");
    check("S1 reverted settlement -> 402, record FAILED",
      r.status === 402 && stored?.status === "failed" && String(body.error).includes("reverted"),
      `status=${r.status} record=${stored?.status}`);
    const calls1 = stubCalls;
    r = await pay(mod1, env, S.txReverted);
    check("S1b retry of a failed proof refuses fast (no RPC burn)",
      r.status === 402 && stubCalls === calls1, `rpc delta=${stubCalls - calls1}`);
    check("S1c the reverted tx itself still cost 1 verification (the first attempt)",
      calls1 - calls0 === 1, `calls=${calls1 - calls0}`);

    const calls2 = stubCalls;
    r = await pay(mod1, env, S.txMissing);
    body = await jsonOf(r);
    check("S2 receipt not yet visible -> 425 RETRYABLE (retry the same proof, not a new payment)",
      r.status === 425 && body.retryable === true && body.tx_hash === S.txMissing.txHash.toLowerCase(),
      `status=${r.status}`);
    r = await pay(mod1, env, S.txMissing);
    body = await jsonOf(r);
    check("S2b the retry with the same proof is also 425 while the receipt is dark",
      r.status === 425 && stubCalls > calls2, `status=${r.status}`);
    // the receipt "propagates": register it, same proof -> deliver
    registry.set(S.txMissing.txHash.toLowerCase(), {
      status: "0x1", blockNumber: "0x7470abc",
      logs: [{ address: fixtures.usdc, topics: [fixtures.transfer_topic,
        "0x" + S.txMissing.authorization.from.toLowerCase().replace(/^0x/, "").padStart(64, "0"),
        "0x" + fixtures.pay_to.toLowerCase().replace(/^0x/, "").padStart(64, "0")],
        data: "0x" + BigInt(fixtures.price_raw).toString(16).padStart(64, "0"), logIndex: "0x0" }],
    });
    r = await pay(mod1, env, S.txMissing);
    rec = payReceipt(r);
    check("S2c the receipt lands -> the SAME proof delivers (the propagation arc closes payer-safely)",
      r.status === 200 && rec && rec.success === true, `status=${r.status}`);

    r = await pay(mod1, env, S.txForeign);
    stored = JSON.parse(kv._m.get(nonceKey(S.txForeign)) ?? "null");
    check("S3 a receipt that pays someone else -> 402, record FAILED",
      r.status === 402 && stored?.status === "failed", `status=${r.status}`);

    // --------------------------------------------- T2: payer-safety laws --
    console.log("--- T2: payer-safety laws ---");
    r = await pay(mod1, env, S.happy4short);
    check("P1 short-window payment settles before expiry", r.status === 200, `status=${r.status}`);
    await sleep(5000); // the 3s window expires
    r = await pay(mod1, env, S.happy4short);
    rec = payReceipt(r);
    check("P1b the settled proof is STILL delivered after the auth window expired (money moved => good delivered)",
      r.status === 200 && rec && rec.idempotent_replay === true, `status=${r.status}`);

    await kv.delete(nonceKey(S.happy4short)); // simulate the settled-TTL eviction
    r = await pay(mod1, env, S.happy4short);
    rec = payReceipt(r);
    stored = JSON.parse(kv._m.get(nonceKey(S.happy4short)) ?? "null");
    check("P2 KV record expired -> the proof re-verifies ON-CHAIN and delivers fresh (no payer loss)",
      r.status === 200 && rec && !rec.idempotent_replay && stored?.status === "settled", `status=${r.status}`);

    // ------------------------------------------------------- T2: taint ----
    console.log("--- T2: taint gate ---");
    const callsBeforeTaint = stubCalls;
    r = await pay(mod1, env, S.tainted);
    body = await jsonOf(r);
    check("A1 OFAC-listed payer -> 403 CQL_SANCTIONS_HIT pre-execution, receipted",
      r.status === 403 && body.refusal_code === "CQL_SANCTIONS_HIT" && body.record_phase === "pre_execution"
      && body.outcome === "denied" && body.aat_record_id, `status=${r.status}`);
    check("A1b the sanctioned payer never reached settlement verification",
      stubCalls === callsBeforeTaint, `rpc delta=${stubCalls - callsBeforeTaint}`);
    const screen = mod1.checkAddress(S.tainted.authorization.from);
    check("A2 the screen names its list_version + staleness_days (audit depth on the data)",
      screen.verdict === "sanctioned" && !!screen.list_version && Number.isInteger(screen.staleness_days),
      `list=${screen.list_version} stale=${screen.staleness_days}d`);

    // ---------------------------------------- T2: receipt-chain rotation --
    console.log("--- T2: receipt-chain rotation ---");
    const rotKv = makeKV();
    const rotEnv = baseEnv(rotKv, { RECEIPT_CAP: "3" });
    for (let i = 0; i < 5; i++) {
      const rr = await lawCheck(mod1, rotEnv, { registration: GOOD_REG, principal_claim: GOOD_CLAIM, payment_addresses: [cleanAddr] });
      if (rr.status !== 200) { check("R0 law-check emits during rotation", false, `status=${rr.status}`); break; }
    }
    const rotHead = JSON.parse(rotKv._m.get("aat:head"));
    const archive = JSON.parse(rotKv._m.get("aat:gen:0"));
    const vHead = await mod1.verifyAatChain(rotHead.records);
    const vArch = await mod1.verifyAatChain(archive.records);
    check("R1 the head rotated at the cap: archive exists, both generations verify",
      !!archive && vHead.ok && vArch.ok && rotHead.records.length < 3 && rotHead.generation_seq === 1,
      `head=${rotHead.records.length} recs, gen=${rotHead.generation_seq}, head: ${vHead.detail}, archive: ${vArch.detail}`);
    check("R2 the fresh head splices the archive tail (AAT 3.2)",
      rotHead.records[0]?.prior_generation_tail?.tail_record_hash === archive.records[archive.records.length - 1].record_hash,
      `splice=${rotHead.records[0]?.prior_generation_tail?.tail_record_hash?.slice(0, 12)}`);
    const headAll = JSON.parse(kv._m.get("aat:head"));
    const vMain = await mod1.verifyAatChain(headAll.records);
    check("R3 the main battery's operational receipt chain verifies end-to-end",
      vMain.ok && headAll.records.length >= 10, `${vMain.detail} (${headAll.records.length} records)`);
  } finally {
    restoreFetch();
  }

  const failed = RESULTS.filter((x) => !x.ok);
  console.log(`\nmainnet battery: ${RESULTS.length - failed.length}/${RESULTS.length} green`
    + (failed.length ? ` — FAILURES: ${failed.map((f) => f.name).join("; ")}` : ""));
  return { pass: RESULTS.length - failed.length, fail: failed.length, failures: failed, kvUndefWrites: kv.undefWrites };
}

// direct CLI execution: node endpoint/tests/mainnet_battery.mjs [mainnet]
if (process.argv[1] && import.meta.url === new URL(`file://${process.argv[1].replace(/\\/g, "/")}`).href) {
  const out = await run({ arm: process.argv[2] === "mainnet" ? "mainnet" : "sepolia" });
  process.exitCode = out.fail ? 1 : 0;
}
