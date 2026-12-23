// worker.js — CQ Labs authority endpoint on Cloudflare Workers (evaluator v0.1)
//
// The D1-D8 deterministic build, wrapped as a Worker fetch handler. This is the
// port of endpoint/server.py + endpoint/law_check.py + endpoint/taint_gate.py.
// NO LLM anywhere; every response names its own audit depth.
//
// Ruled D7 (merchant boundary): this worker sells its own goods and its own
// judgment; it NEVER becomes a transfer service, takes custody of no
// third-party funds, and holds no keys.
//
// PAYER-SAFETY LAW (PLAN §22 blockers, 2026-12-22): money moved ⇒ good
// delivered. The settlement is persisted to KV BEFORE the release attempt; the
// nonce records `settled` only at release-completion, never at verification.
// Any retry presenting the SAME proof (same tx + authorization + signature)
// resumes or replays the release — the payer is never charged twice (the
// on-chain EIP-3009 nonce burns on execution) and never left paid-without-good.
// Payments FAIL CLOSED without the STATE KV binding (a missing durable state
// is a payer-loss hazard, so payments are refused, not degraded).
//
// Honest durability limits (also in /health):
//   - the STATE KV namespace holds the nonce records and the AAT receipt
//     chain. Cloudflare KV is eventually consistent and its read-modify-write
//     is NOT transactional: concurrent cross-isolate receipt appends can lose
//     a record, and two isolates can both serve the same static good (benign —
//     one payment, one static file). Payer-safety does NOT depend on the KV
//     race window: the on-chain settlement receipt is the ultimate durable
//     proof, and a KV miss re-verifies from the chain.
//   - nonce records expire (pending/failed 48h, settled 7d); a re-presented
//     proof whose record expired re-verifies on-chain and delivers again.
//   - the OFAC snapshot is embedded (ofac_snapshot.generated.js); snapshot
//     freshness is a deploy-time property. Runtime re-fetch of the 5.8 MB SDN
//     export would exceed Worker CPU limits; KV + cron is the named follow-up.
//   - EIP-712 signer recovery uses a self-contained pure-JS keccak256 +
//     secp256k1 ecrecover (Web Crypto has no secp256k1). Validated against
//     eth_account-generated vectors: endpoint/tests/eip712_vectors.json +
//     endpoint/worker.test.js (`node endpoint/worker.test.js`); the vectors
//     were cross-validated in a live browser JS engine at build time.
//
// Generated files (provenance in each file's header):
//   - data/ofac_snapshot.generated.js  <- endpoint/data/ofac_digital_currency_addresses.json
//   - report.generated.js              <- reports/agents-with-money-v0.md

import { OFAC_SNAPSHOT } from "./ofac_snapshot.generated.js";
import { REPORT_MD } from "./report.generated.js";

// ------------------------------------------------------------ config --------
export const CONFIG = {
  NETWORK: "base-sepolia",
  CHAIN_ID: 84532, // ruled D1: Base
  RPC_URL: "https://sepolia.base.org",
  USDC_ADDRESS: "0x036cbd53842c5426634e7929541ec2318f3dcf7e",
  PAY_TO: "0xedca4915a753bd634dda143a06febb26dd493320",
  MAX_AMOUNT_REQUIRED: "1500000",
  MAX_AMOUNT_INT: 1500000,
  PRICE_USD: "1.50",
  RESOURCE: "https://cqlabs-agents-economy.cqlabs.workers.dev/report", // the ACTUAL paid endpoint; the branded agents.cqlabs.co/report path is a static-site 404 until the zone moves to Cloudflare with a Workers route (named follow-up)
  AGENT_ID: "urn:cq-labs:agent:authority-endpoint",
  AGENT_VERSION: "0.1.0",
  PRINCIPAL: {
    principal_type: "organization",
    principal_id: "CQ Labs",
    authority_ref: "https://github.com/CQ-Labs/cqlabs-agent-economy",
  },
  // durable-state laws (PLAN §22)
  NONCE_TTL_S: 172_800,    // pending/failed nonce records: 48h
  SETTLED_TTL_S: 604_800,  // settled (idempotency ledger) records: 7d
  RECEIPT_CAP: 256,        // records per KV receipt generation, then rotate (AAT §3.2 splice)
};

const EIP712_DOMAIN = {
  name: "USDC", // sepolia verified on-chain 2026-12-21: NOT "USD Coin" — mainnet Base is the MIRROR IMAGE
  version: "2",
  chainId: CONFIG.CHAIN_ID,
  verifyingContract: CONFIG.USDC_ADDRESS,
};
// per-request domain: the mainnet Base USDC contract verifies over name "USD Coin" /
// version "2" (DOMAIN_SEPARATOR match verified against the live contract 2026-12-24),
// while the sepolia deployment verifies over "USDC" — so the name rides the deploy
// bindings (EIP712_DOMAIN_NAME) and the 402 quote advertises the same pair the payer
// must sign over.
function eip712Domain() {
  return {
    name: String(env().EIP712_DOMAIN_NAME || "USDC"),
    version: "2",
    chainId: Number(env().CHAIN_ID),
    verifyingContract: env().USDC_ADDRESS,
  };
}

const EVALUATOR_VERSION = "law-check v0.1";
const SCHEMA_VERSION = "draft-sharif-agent-audit-trail-12";

// ---------------------------------------------------- jcs + sha-256 ----------
// RFC 8785 canonical JSON for this corpus's value domain (strings + integers
// within ±2^53, no floats): sorted keys, compact separators — the same law as
// log/aat.py. Keys here are ASCII, where code-unit sort == code-point sort.
export function jcs(obj) {
  if (obj === null || typeof obj !== "object") return JSON.stringify(obj);
  if (Array.isArray(obj)) return "[" + obj.map(jcs).join(",") + "]";
  const keys = Object.keys(obj).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + jcs(obj[k])).join(",") + "}";
}

async function sha256Hex(bytes) {
  const d = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
const enc = new TextEncoder();
const hexToBytes = (hex) => {
  const h = hex.replace(/^0x/, "");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
};
const bytesToHex = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");

// ---------------------------------------------------- keccak-256 (pure JS) ---
// Keccak-f[1600], padding 0x01 (Keccak, NOT SHA3's 0x06), rate 1088 bits.
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROT = [
  [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
];
const ROTL64 = (v, n) => (n === 0 ? v : ((v << BigInt(n)) | (v >> (64n - BigInt(n)))) & 0xffffffffffffffffn);
const MASK64 = (v) => v & 0xffffffffffffffffn;

function keccakF(state) {
  for (let round = 0; round < 24; round++) {
    // theta
    const c = [], d = [];
    for (let x = 0; x < 5; x++) c[x] = state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4];
    for (let x = 0; x < 5; x++) d[x] = c[(x + 4) % 5] ^ ROTL64(c[(x + 1) % 5], 1);
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) state[x][y] ^= d[x];
    // rho + pi
    const b = Array.from({ length: 5 }, () => new Array(5).fill(0n));
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) b[y][(2 * x + 3 * y) % 5] = ROTL64(state[x][y], KECCAK_ROT[x][y]);
    // chi
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++)
      state[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y] & 0xffffffffffffffffn) & b[(x + 2) % 5][y]);
    // iota
    state[0][0] ^= KECCAK_RC[round];
  }
}

export function keccak256(bytes) {
  const rate = 136; // bytes
  const state = Array.from({ length: 5 }, () => new Array(5).fill(0n));
  // pad10*1 with Keccak domain byte 0x01
  const padded = new Uint8Array(Math.ceil((bytes.length + 1) / rate) * rate);
  padded.set(bytes);
  padded[bytes.length] = 0x01;
  padded[padded.length - 1] |= 0x80;
  const laneAt = (i) => {
    let lane = 0n;
    for (let j = 0; j < 8; j++) lane |= BigInt(padded[i * 8 + j]) << BigInt(8 * j);
    return lane;
  };
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) {
      const x = i % 5, y = Math.floor(i / 5);
      state[x][y] = MASK64(state[x][y] ^ laneAt(off / 8 + i));
    }
    keccakF(state);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    const lane = state[i % 5][Math.floor(i / 5)];
    for (let j = 0; j < 8; j++) out[i * 8 + j] = Number((lane >> BigInt(8 * j)) & 0xffn);
  }
  return out;
}

// ------------------------------------------------ secp256k1 ecrecover --------
const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = [
  0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
];
const mod = (a, m) => ((a % m) + m) % m;
function modInv(a, m) {
  // extended Euclid
  let [old_r, r] = [mod(a, m), m];
  let [old_s, s] = [1n, 0n];
  while (r !== 0n) {
    const q = old_r / r;
    [old_r, r] = [r, old_r - q * r];
    [old_s, s] = [s, old_s - q * s];
  }
  return mod(old_s, m);
}
const ptAdd = ([x1, y1], [x2, y2]) => {
  if (x1 === null) return [x2, y2];
  if (x2 === null) return [x1, y1];
  if (x1 === x2 && mod(y1 + y2, P) === 0n) return [null, null];
  const lam = x1 === x2 && y1 === y2 ? mod(3n * x1 * x1, P) * modInv(2n * y1, P) : mod(y2 - y1, P) * modInv(mod(x2 - x1, P), P);
  const x3 = mod(lam * lam - x1 - x2, P);
  return [x3, mod(lam * (x1 - x3) - y1, P)];
};
const ptMul = (k, pt) => {
  let acc = [null, null], add = pt;
  k = mod(k, N);
  while (k !== 0n) {
    if (k & 1n) acc = ptAdd(acc, add);
    add = ptAdd(add, add);
    k >>= 1n;
  }
  return acc;
};

// recover the 20-byte address from (digestHex — 32-byte hex string, r, s, recid)
export function ecrecoverAddress(digestHex, r, s, recid) {
  if (recid < 0 || recid > 3) throw new Error("bad recid");
  const z = BigInt("0x" + String(digestHex).replace(/^0x/, ""));
  let x = r + (recid >= 2 ? N : 0n);
  if (x >= P) throw new Error("bad r");
  const y2 = mod(x * x * x + 7n, P);
  let y = modPow(y2, (P + 1n) / 4n, P);
  if (mod(y * y, P) !== y2) throw new Error("not on curve");
  if ((y & 1n) !== BigInt(recid & 1)) y = P - y;
  const rInv = modInv(r, N);
  const u1 = mod(-z * rInv, N);
  const u2 = mod(s * rInv, N);
  const Q = ptAdd(ptMul(u1, G), ptMul(u2, [x, y]));
  if (Q[0] === null) throw new Error("point at infinity");
  const digestOfPub = keccak256(new Uint8Array([...hexToBytes64(Q[0]), ...hexToBytes64(Q[1])]));
  return "0x" + bytesToHex(digestOfPub.slice(12));
}
function hexToBytes64(v) {
  const h = v.toString(16).padStart(64, "0");
  return hexToBytes(h);
}
function modPow(b, e, m) {
  let acc = 1n, base = mod(b, m);
  while (e > 0n) {
    if (e & 1n) acc = mod(acc * base, m);
    base = mod(base * base, m);
    e >>= 1n;
  }
  return acc;
}

// EIP-712: digest = keccak256(0x1901 || keccak256(domain) || keccak256(message))
export function eip712Digest(domain, types, message) {
  const domainTypehash = keccak256(enc.encode(
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"));
  const msgTypehash = keccak256(enc.encode(
    "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"));
  const hashStructDomain = keccak256(concat(
    hexToBytes(bytesToHex(domainTypehash)),
    hexToBytes(pad32(bytesToHex(keccak256(enc.encode(domain.name))))),
    hexToBytes(pad32(bytesToHex(keccak256(enc.encode(domain.version))))),
    hexToBytes(pad32Num(domain.chainId)),
    hexToBytes(pad32(domain.verifyingContract.replace(/^0x/, "").toLowerCase())),
  ));
  const hashStructMsg = keccak256(concat(
    hexToBytes(bytesToHex(msgTypehash)),
    hexToBytes(pad32(message.from.replace(/^0x/, "").toLowerCase())),
    hexToBytes(pad32(message.to.replace(/^0x/, "").toLowerCase())),
    hexToBytes(pad32Num(message.value)),
    hexToBytes(pad32Num(message.validAfter)),
    hexToBytes(pad32Num(message.validBefore)),
    hexToBytes(pad32(message.nonce.replace(/^0x/, "").toLowerCase())),
  ));
  return keccak256(concat(new Uint8Array([0x19, 0x01]), hashStructDomain, hashStructMsg));
}
const concat = (...arrs) => {
  const total = arrs.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
};
const pad32 = (hex) => hex.toLowerCase().padStart(64, "0");
const pad32Num = (num) => BigInt(num).toString(16).padStart(64, "0");

// full recovery from a 65-byte hex signature over the USDC TransferWithAuthorization
export function recoverPayer(authorization, signatureHex) {
  const sig = hexToBytes(signatureHex);
  if (sig.length !== 65) throw new Error("signature must be 65 bytes");
  const r = BigInt("0x" + bytesToHex(sig.slice(0, 32)));
  const s = BigInt("0x" + bytesToHex(sig.slice(32, 64)));
  let recid = sig[64];
  if (recid >= 27) recid -= 27;
  const digest = eip712Digest(eip712Domain(), null, {
    from: authorization.from,
    to: authorization.to,
    value: authorization.value,
    validAfter: authorization.validAfter,
    validBefore: authorization.validBefore,
    nonce: authorization.nonce,
  });
  return ecrecoverAddress(bytesToHex(digest), r, s, recid); // lowercase 0x address
}

// ------------------------------------------------------------ taint gate -----
// OFAC SDN digital-currency screen — same law as endpoint/taint_gate.py.
// Embedded snapshot: freshness is a deploy-time property (named honestly).
export function normalizeAddressKeys(addr) {
  const a = String(addr).trim();
  const keys = [a];
  const low = a.toLowerCase();
  if (low.startsWith("0x") || low.startsWith("zx")) keys.push(low);
  return keys;
}
let TAINT_INDEX = null;
function taintIndex() {
  if (TAINT_INDEX === null) {
    TAINT_INDEX = new Map();
    for (const row of OFAC_SNAPSHOT.addresses) {
      for (const key of normalizeAddressKeys(row.address)) TAINT_INDEX.set(key, {
        symbol: row.symbol, sdn_id: row.sdn_id, sdn_name: row.sdn_name,
      });
    }
  }
  return TAINT_INDEX;
}
export function checkAddress(addr) {
  const now = new Date().toISOString().replace(/\.(\d{3})\d*Z$/, ".$1Z");
  const base = {
    verdict: "clean", list_version: OFAC_SNAPSHOT.list_version,
    checked_at: now, source: "embedded-snapshot (deploy-time)",
    staleness_days: stalenessDays(), match: null,
  };
  for (const key of normalizeAddressKeys(addr)) {
    const hit = taintIndex().get(key);
    if (hit) return { ...base, verdict: "sanctioned", match: hit };
  }
  return base;
}
function stalenessDays() {
  const fetched = OFAC_SNAPSHOT.fetched_at.slice(0, 10);
  return Math.floor((Date.now() - Date.parse(fetched + "T00:00:00Z")) / 86_400_000);
}
export function checkAddresses(addrs) {
  const results = addrs.map((a) => checkAddress(String(a)));
  const verdicts = results.map((r) => r.verdict);
  const worst = verdicts.includes("sanctioned") ? "sanctioned" : "clean"; // embedded: never "unknown"
  return { verdict: worst, results, checked_at: new Date().toISOString().replace(/\.(\d{3})\d*Z$/, ".$1Z") };
}

// ---------------------------------------------------------- receipt chains ---
// legacy law (log/verify.py): hash(n) = sha256(prev + '|' + JCS(entry minus n/prev/hash))
export async function verifyLegacyChain(lines) {
  let prev = "GENESIS";
  for (const e of lines) {
    const body = Object.fromEntries(Object.entries(e).filter(([k]) => !["hash", "n", "prev"].includes(k)));
    const expect = await sha256Hex(enc.encode(prev + "|" + jcs(body)));
    if (expect !== e.hash || e.prev !== prev) return { ok: false, detail: `entry n=${e.n} hash/prev mismatch` };
    prev = e.hash;
  }
  return { ok: true, detail: `${lines.length} receipts, head=${prev.slice(0, 16)}…` };
}
// AAT law (log/aat.py): prev_hash(N) = sha256(JCS(record(N-1))), record_hash(N) = sha256(JCS(record))
export async function verifyAatChain(lines) {
  let prevHash = null;
  for (let i = 0; i < lines.length; i++) {
    const e = lines[i];
    if (e.record_hash === undefined) return { ok: false, detail: `record ${i} missing record_hash` };
    const body = Object.fromEntries(Object.entries(e).filter(([k]) => k !== "record_hash"));
    const expect = await sha256Hex(enc.encode(jcs(body)));
    if (e.prev_hash !== prevHash || expect !== e.record_hash)
      return { ok: false, detail: `sequence ${e.sequence_number} hash/prev mismatch` };
    prevHash = e.record_hash;
  }
  return { ok: true, detail: `${lines.length} records, head=${prevHash.slice(0, 16)}…` };
}

// ------------------------------------------------------------ law check ------
const MANDATORY_REG_FIELDS = ["name", "description", "url", "version", "provider"];
const WEIGHTS = { registration: 20, principal_of_record: 30, payment_taint: 30, receipt_chain: 20 };
const REFUSAL_NO_PRINCIPAL = "CQL_NO_PRINCIPAL";
const REFUSAL_SANCTIONS_HIT = "CQL_SANCTIONS_HIT";
const SELF_HOSTS = new Set(["agents.cqlabs.co", "cqlabs.co", "www.cqlabs.co"]);
const SELF_REPO_PREFIXES = ["github.com/cq-labs/", "raw.githubusercontent.com/cq-labs/"];
const NAMED_LIMITS =
  "NOT checked in v0.1: ERC-8004 on-chain identity-registry reads; registration " +
  "ownership/signature/liveness (fields are presence-checked only); responsibility-URL " +
  "resolution; receipt-chain content beyond hash linkage; reputation or history scoring; " +
  "anything model-based (no LLM anywhere)";

function isSelf(payload, registration) {
  for (const url of [payload.agent_registration_url, payload.receipt_chain_url]) {
    if (typeof url === "string") {
      try {
        const u = new URL(url.toLowerCase());
        if (SELF_HOSTS.has(u.hostname) || SELF_REPO_PREFIXES.some((p) => (u.hostname + u.pathname).startsWith(p))) return true;
      } catch { /* not a URL */ }
    }
  }
  if (registration && typeof registration === "object") {
    try {
      if (SELF_HOSTS.has(new URL(String(registration.url || "")).hostname)) return true;
    } catch { /* not a URL */ }
    const prov = registration.provider || {};
    if (typeof prov === "object" && String(prov.organization || "").trim().toLowerCase() === "cq labs") return true;
    if (String(registration.name || "").toLowerCase().startsWith("cq labs")) return true;
  }
  const claim = payload.principal_claim || {};
  if (typeof claim === "object" && String(claim.name || "").trim().toLowerCase() === "cq labs") return true;
  for (const key of ["agent_id", "urn"]) {
    if (String(payload[key] || "").toLowerCase().startsWith("urn:cq-labs:")) return true;
  }
  return false;
}

async function fetchText(url) {
  const resp = await fetch(url, {
    headers: { "User-Agent": "Mozilla/5.0 (CQ-Labs-law-check)" },
    signal: AbortSignal.timeout(15_000),
  });
  if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
  return await resp.text();
}

export async function checkRegistration(payload) {
  const out = { name: "registration", weight: WEIGHTS.registration };
  const inline = payload.registration;
  const url = payload.agent_registration_url;
  if (inline === undefined && !url) {
    return { ...out, result: "not_presented", detail: "no registration object or agent_registration_url in payload" };
  }
  let reg, src;
  if (inline !== undefined) {
    reg = inline; src = "inline registration object";
  } else {
    let body;
    try {
      body = await fetchText(url);
    } catch (exc) {
      return { ...out, result: "fail", detail: `agent_registration_url fetch failed: ${exc}` };
    }
    try {
      reg = JSON.parse(body); src = `fetched ${url}`;
    } catch (exc) {
      return { ...out, result: "fail", detail: `registration file at ${url} does not parse as JSON: ${exc}` };
    }
  }
  if (!reg || typeof reg !== "object" || Array.isArray(reg)) {
    return { ...out, result: "fail", detail: `registration (${src}) is not a JSON object` };
  }
  const missing = MANDATORY_REG_FIELDS.filter((f) => !(f in reg));
  const prov = reg.provider;
  if (prov && typeof prov === "object" && !Array.isArray(prov)) {
    missing.push(...["organization", "url"].filter((f) => !(f in prov)).map((f) => `provider.${f}`));
  } else {
    missing.push("provider{}");
  }
  if (missing.length) {
    return { ...out, result: "fail", detail: `registration (${src}) missing mandatory ERC-8004 fields: ${missing.join(", ")}` };
  }
  return {
    ...out, result: "pass", registration: reg,
    detail: `registration (${src}) parses; mandatory ERC-8004 fields present (presence-checked: ${MANDATORY_REG_FIELDS.join(", ")}, provider.organization, provider.url)`,
  };
}

export function checkPrincipal(payload) {
  const out = { name: "principal_of_record", weight: WEIGHTS.principal_of_record };
  const claim = payload.principal_claim;
  if (!claim || typeof claim !== "object") {
    return { ...out, result: "refused", refusal_code: REFUSAL_NO_PRINCIPAL, detail: "no principal_claim in payload — no principal of record named" };
  }
  const name = String(claim.name || "").trim();
  const rurl = String(claim.responsibility_url || "").trim();
  if (!name || !/^https?:\/\/\S+$/.test(rurl)) {
    return {
      ...out, result: "refused", refusal_code: REFUSAL_NO_PRINCIPAL,
      detail: `principal_claim does not name a principal of record (name=${JSON.stringify(name)}, responsibility_url=${JSON.stringify(rurl)}) — both are required`,
    };
  }
  return { ...out, result: "pass", detail: `principal of record named: ${name} (responsibility ${rurl}) — URL shape checked, NOT resolved (named limit)` };
}

export function checkPaymentTaint(payload) {
  const out = { name: "payment_taint", weight: WEIGHTS.payment_taint };
  const addrs = payload.payment_addresses;
  if (!Array.isArray(addrs) || addrs.length === 0) {
    return { ...out, result: "not_presented", detail: "no payment_addresses presented — nothing screened" };
  }
  const screen = checkAddresses(addrs.map((a) => String(a)));
  out.taint = screen;
  if (screen.verdict === "sanctioned") {
    const hits = screen.results.filter((r) => r.verdict === "sanctioned").map((r) => r.match);
    return { ...out, result: "refused", refusal_code: REFUSAL_SANCTIONS_HIT, detail: `OFAC SDN digital-currency address hit: ${JSON.stringify(hits)}` };
  }
  return { ...out, result: "pass", detail: `${addrs.length} address(es) screened against OFAC SDN digital-currency data (embedded snapshot: list ${OFAC_SNAPSHOT.list_version})` };
}

export async function checkReceiptChain(payload) {
  const out = { name: "receipt_chain", weight: WEIGHTS.receipt_chain };
  const url = payload.receipt_chain_url;
  if (!url) return { ...out, result: "not_presented", detail: "no receipt_chain_url presented" };
  let body;
  try {
    body = await fetchText(String(url));
  } catch (exc) {
    return { ...out, result: "fail", detail: `receipt_chain_url fetch failed: ${exc}` };
  }
  let lines;
  try {
    lines = body.split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l));
  } catch (exc) {
    return { ...out, result: "fail", detail: `receipt chain does not parse as JSONL: ${exc}` };
  }
  if (lines.length === 0) return { ...out, result: "fail", detail: "receipt chain is empty" };
  const isAat = lines.every((e) => "prev_hash" in e || e.schema_version === SCHEMA_VERSION);
  const res = isAat ? await verifyAatChain(lines) : await verifyLegacyChain(lines);
  const law = isAat ? "AAT-12 (JCS/SHA-256, prev_hash law)" : "legacy sha256(prev|canonical(entry))";
  if (!res.ok) return { ...out, result: "fail", detail: `receipt chain (${law}) BROKEN: ${res.detail}` };
  return { ...out, result: "pass", detail: `receipt chain verifies (${law}): ${res.detail}` };
}

export async function evaluate(payload) {
  payload = payload && typeof payload === "object" ? payload : {};
  const regCheck = await checkRegistration(payload);
  const checks = [
    regCheck,
    checkPrincipal(payload),
    checkPaymentTaint(payload),
    await checkReceiptChain(payload),
  ];
  const refusals = checks.filter((c) => c.result === "refused");
  const failures = checks.filter((c) => c.result === "fail");
  const score = checks.filter((c) => c.result === "pass").reduce((n, c) => n + c.weight, 0);
  const selfAttested = isSelf(payload, regCheck.registration);
  const verdictClass = refusals.length ? "refused" : failures.length ? "fail" : "pass";
  const response = refusals.length ? 0 : score; // refusal class binary (ruled D3)
  const taintCheck = checks[2];
  const listVersion = taintCheck.taint ? OFAC_SNAPSHOT.list_version : null;
  const auditDepth =
    `${EVALUATOR_VERSION} audit depth: registration parse + ERC-8004 mandatory-field ` +
    `PRESENCE (${MANDATORY_REG_FIELDS.join(", ")}, provider.*); principal-of-record ` +
    `presence + responsibility-URL shape; payment addresses screened against OFAC SDN ` +
    `digital-currency data (${listVersion || "screen not performed"}); receipt-chain ` +
    `hash-linkage when presented; scored spectrum weights ` +
    `(registration ${WEIGHTS.registration}/principal ${WEIGHTS.principal_of_record}/` +
    `taint ${WEIGHTS.payment_taint}/chain ${WEIGHTS.receipt_chain}); ${NAMED_LIMITS}`;
  const verdict = {
    response,
    verdict_class: verdictClass,
    checks: checks.map(({ registration, taint, ...rest }) => rest),
    audit_depth: auditDepth,
    evaluator_version: EVALUATOR_VERSION,
    network: "base-sepolia (chainId 84532)",
    no_llm: true,
    checked_at: new Date().toISOString().replace(/\.(\d{3})\d*Z$/, ".$1Z"),
    findings: checks.filter((c) => c.result === "fail" || c.result === "not_presented").map((c) => c.detail),
    self_attested: selfAttested,
    standing_note: selfAttested
      ? "self-attested (ruled D2): validated but NOT counted toward third-party standing"
      : null,
  };
  if (refusals.length) {
    verdict.refusal_code = refusals[0].refusal_code;
    verdict.findings.unshift(refusals[0].detail);
  }
  return verdict;
}

// --------------------------------------------- durable state (STATE KV) ------
// PLAN §22 blocker 2: the nonce records, the settlement records and the
// receipt generations persist across isolates in the STATE KV namespace.
// Payer-safety does not depend on KV's consistency: the on-chain settlement
// receipt is the ultimate proof, and a KV miss re-verifies from the chain.
let _env = null;
function env() { return _env || CONFIG; }
function stateBinding() { return env().STATE || null; }
function nowIso() { return new Date().toISOString().replace(/\.(\d{3})\d*Z$/, ".$1Z"); }

async function nonceGet(nonceHex) {
  const b = stateBinding();
  if (!b) return null;
  try {
    const raw = await b.get("nonce:" + nonceHex);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null; // a KV read miss is a re-verify trigger, never a payer hazard
  }
}

async function noncePut(nonceHex, rec) {
  const b = stateBinding();
  if (!b) return false;
  const ttl = rec.status === "settled" ? CONFIG.SETTLED_TTL_S : CONFIG.NONCE_TTL_S;
  await b.put("nonce:" + nonceHex, jcs(rec), { expirationTtl: ttl });
  return true;
}

// The payment-proof identity: same tx + same authorization + same signature.
// Normalized lowercase so a re-presented proof from a different client stack
// matches.
async function proofHash(p) {
  return await sha256Hex(enc.encode(jcs({
    txHash: String(p.txHash || "").toLowerCase(),
    from: String(p.from || "").toLowerCase(),
    to: String(p.to || "").toLowerCase(),
    value: String(p.value),
    validAfter: String(p.validAfter),
    validBefore: String(p.validBefore),
    nonce: String(p.nonce).toLowerCase(),
    signature: String(p.signature).toLowerCase(),
  })));
}

// --------------------------------------------------- AAT receipts (KV) -------
// The receipt chain persists in STATE KV under "aat:head"
// ({session_id, generation_seq, records}); at RECEIPT_CAP the head rotates to
// an archive key ("aat:gen:<n>", no TTL) and the next record splices the
// archive's tail via prior_generation_tail (AAT §3.2 law). Appends are
// serialized within the isolate by a promise chain; CROSS-isolate appends are
// non-transactional (named limit — a lost append is a completeness gap in the
// operational chain, never a payer hazard; the estate's chain of record is
// the repo log + the on-chain anchor).
const receiptState = { head: null, loaded: false, durable: null };
let emitQueue = Promise.resolve();

function aatRecord(sessionId, seq, actionType, actionDetail, outcome, recordPhase, parentId, prevHash, extra) {
  const rec = {
    record_id: crypto.randomUUID(),
    timestamp: nowIso(),
    agent_id: CONFIG.AGENT_ID,
    principal: CONFIG.PRINCIPAL,
    agent_version: CONFIG.AGENT_VERSION,
    session_id: sessionId,
    action_type: actionType,
    action_detail: actionDetail,
    outcome,
    trust_level: "L1",
    recording_mode: "self",
    parent_record_id: parentId,
    prev_hash: prevHash,
    record_phase: recordPhase,
    sequence_number: seq,
    schema_version: SCHEMA_VERSION,
    ...extra,
  };
  return rec;
}

const headCache = new WeakMap(); // one cached head per KV binding (an isolate may see several in tests)
async function loadHead() {
  const b = stateBinding();
  if (b && headCache.has(b)) return headCache.get(b);
  let head = null;
  if (b) {
    try {
      const raw = await b.get("aat:head");
      if (raw) head = JSON.parse(raw);
    } catch { /* fall through to a fresh head */ }
    if (!head) head = { session_id: null, generation_seq: 0, records: [] };
    headCache.set(b, head); // a bound head NEVER falls back to the memory head
  } else {
    // stateless degrade: one memory head for the isolate (payments fail-closed anyway)
    head = receiptState.memHead || (receiptState.memHead = { session_id: null, generation_seq: 0, records: [] });
  }
  receiptState.durable = !!b;
  return head;
}

async function saveHead(head) {
  const b = stateBinding();
  if (b) await b.put("aat:head", jcs(head)); // no TTL: the receipt chain does not expire
}

export function emit(actionType, actionDetail, outcome, recordPhase = "concurrent", extra = {}) {
  // serialize appends within this isolate (await-points make emit re-entrant)
  const run = async () => {
    const head = await loadHead();
    let prev = head.records.length ? head.records[head.records.length - 1] : null;
    let rotateTail = null;
    const cap = Number(env().RECEIPT_CAP) || CONFIG.RECEIPT_CAP;
    if (head.records.length >= cap) {
      // rotate: archive the full head, start a fresh generation spliced to it
      const b = stateBinding();
      if (b) {
        const archiveId = "cqlabs-kv-gen-" + head.generation_seq;
        await b.put("aat:gen:" + head.generation_seq, jcs({
          generation_id: archiveId,
          spliced_to: head.records[0]?.prior_generation_tail?.prev_generation_id || null,
          records: head.records,
        }));
        rotateTail = {
          prev_generation_id: archiveId,
          tail_record_hash: head.records[head.records.length - 1].record_hash,
        };
        head.generation_seq += 1;
        head.records = [];
        prev = null;
      }
      // without a binding the head keeps growing in memory (degraded, flagged)
    }
    if (!head.session_id) head.session_id = crypto.randomUUID();
    const seq = prev ? prev.sequence_number + 1 : 0;
    let tail = null;
    if (!prev) {
      tail = rotateTail || {
        prev_generation_id: env().AAT_TAIL_GENERATION || "cqlabs-aat-gen2",
        tail_record_hash: env().AAT_TAIL_HASH || null,
      };
    }
    const rec = aatRecord(head.session_id, seq, actionType, actionDetail, outcome, recordPhase,
      prev ? prev.record_id : null, prev ? prev.record_hash : null, tail ? { prior_generation_tail: tail } : {});
    rec.record_hash = await sha256Hex(enc.encode(jcs(rec)));
    head.records.push(rec);
    await saveHead(head);
    return rec;
  };
  const q = emitQueue.then(run, run);
  emitQueue = q.then(() => {}, () => {});
  return q;
}

// ------------------------------------------- settlement verification ---------
// x402-v2 transaction-proof shape: the payment proof is the on-chain
// transaction receipt itself — no baseline, no delta. The receipt is read
// from public RPCs and checked for the USDC Transfer event matching the
// authorization (from, to, value).
const TRANSFER_TOPIC = "0x" + Array.from(keccak256(new TextEncoder().encode("Transfer(address,address,uint256)"))).map((b) => b.toString(16).padStart(2, "0")).join("");

// A retryable verification failure (receipt not yet visible / RPC outage):
// the payer's answer is "retry the SAME proof", never "start a new payment".
class SettlementRetryable extends Error {}

async function verifySettlementTx(txHash, auth) {
  const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getTransactionReceipt", params: [txHash] });
  let receipt = null;
  let rpcDown = false;
  for (const rpc of rpcEndpoints()) {
    try {
      const resp = await fetch(rpc, { method: "POST", headers: { "Content-Type": "application/json" }, body, signal: AbortSignal.timeout(15_000) });
      const j = await resp.json();
      if (j && j.result) { receipt = j.result; break; }
      if (j && j.error) rpcDown = true;
    } catch (exc) { rpcDown = true; /* next endpoint */ }
  }
  if (!receipt) {
    throw new SettlementRetryable("the settlement receipt was not found on any public RPC" +
      (rpcDown ? " (an RPC endpoint also errored)" : "") + " — it may still be propagating; retry the same proof");
  }
  if (String(receipt.status).toLowerCase() !== "0x1") throw new Error("the settlement tx reverted on-chain — no funds moved");
  const fromTopic = "0x" + String(auth.from).toLowerCase().replace(/^0x/, "").padStart(64, "0");
  const toTopic = "0x" + String(env().PAY_TO).toLowerCase().replace(/^0x/, "").padStart(64, "0");
  const hit = (receipt.logs || []).find((l) =>
    l.address && l.address.toLowerCase() === String(env().USDC_ADDRESS).toLowerCase() &&
    l.topics && l.topics[0] === TRANSFER_TOPIC &&
    l.topics[1] && l.topics[1].toLowerCase() === fromTopic &&
    l.topics[2] && l.topics[2].toLowerCase() === toTopic &&
    BigInt("0x" + String(l.data).replace(/^0x/, "")) >= BigInt(env().MAX_AMOUNT_REQUIRED));
  if (!hit) throw new Error("no USDC Transfer event to the merchant matching the authorization was found in the settlement receipt");
  return { block: receipt.blockNumber, log_index: hit.logIndex, verified_at: nowIso() };
}

function rpcEndpoints() {
  // per-request, binding-driven: the module-freeze trap (a mainnet deploy polling
  // sepolia RPCs forever) was caught by the rite's pre-flight verification
  const isMain = String(env().NETWORK || "").includes("main");
  return [
    String(env().RPC_URL),
    isMain ? "https://base.llamarpc.com" : "https://base-sepolia-rpc.publicnode.com",
    isMain ? "https://base-public-node.nethermind.io" : "https://base-sepolia.drpc.org",
    isMain ? "https://mainnet.base.org" : "https://base-sepolia.gateway.tenderly.co",
  ].map(String);
}

// ------------------------------------------------------------ http helpers ---
function json(body, status = 200) {
  return new Response(JSON.stringify(body, null, 2) + "\n", {
    status,
    headers: { "Content-Type": "application/json" },
  });
}
function paymentRequired(error) {
  // every advertised field is binding-driven (env()) — the rite caught the static
  // CONFIG versions advertising testnet values on a mainnet deployment
  return json({
    x402Version: 1,
    error,
    accepts: [{
      scheme: "exact", network: String(env().NETWORK),
      maxAmountRequired: String(env().MAX_AMOUNT_REQUIRED),
      payTo: env().PAY_TO, asset: env().USDC_ADDRESS, resource: env().RESOURCE,
      description: "reports/agents-with-money-v0.md - estate-authored analysis of agents with money; deterministic x402 settlement",
      mimeType: "text/markdown",
      extra: { name: String(env().EIP712_DOMAIN_NAME || "USDC"), version: "2" },
    }],
    audit: "402 price quote only - no verification performed on this request",
  }, 402);
}
function tooEarly(error, txHash) {
  return json({
    error, retryable: true, retry_after_s: 3, tx_hash: txHash,
    audit: "payment received but the on-chain proof is not yet verifiable - retry the SAME X-PAYMENT header; do not start a new payment",
  }, 425);
}

async function serveRelease(auth, signer, nonceHex, txHash, settlement, opts) {
  // opts: { rec, replay } — rec is the durable nonce record; replay marks an
  // idempotent re-delivery of an already-settled proof.
  const rec = opts.rec;
  let post, receipt;
  if (opts.replay) {
    // a re-delivery is NOT a new money movement: one decision record linked to
    // the original authorization pair, no new pre/post pair (D5 stays 1:1 with
    // real settlements)
    rec.replay_count = (rec.replay_count || 0) + 1;
    rec.released_at = nowIso();
    const rel = await emit("decision", {
      event: "replay_served", nonce: nonceHex, tx_hash: txHash, payer: signer,
      original_pre_record_id: rec.pre_record_id || null,
      replay_count: rec.replay_count,
      detail: "settled proof re-presented; the good re-delivered idempotently (payer-safety law: money moved ⇒ good delivered)",
    }, "success", "post_execution");
    await noncePut(nonceHex, rec);
    receipt = {
      success: true, network: CONFIG.NETWORK, payer: signer, payTo: CONFIG.PAY_TO,
      value: String(auth.value), nonce: nonceHex, txHash,
      idempotent_replay: true,
      audit: `idempotent re-delivery of a settled proof (settlement verified on-chain: tx ${txHash}, block ${settlement.block}); no new charge (the EIP-3009 nonce burned on execution)`,
      aat: { aat_record_id: rel.record_id, pre_record_id: rec.pre_record_id || null, authorization_record_id: rec.pre_record_id || null, idempotent_replay: true },
    };
  } else {
    // first delivery (fresh release, or resuming a release killed after
    // settlement but before completion): the pre record already exists
    // (rec.pre_record_id); emit the post record and complete.
    post = await emit("tool_call", {
      endpoint: "/report", network: CONFIG.NETWORK, asset: CONFIG.USDC_ADDRESS,
      payer: signer, amount_raw: Number(auth.value), nonce: nonceHex, tx_hash: txHash,
      settlement: { block: settlement.block, log_index: settlement.log_index },
      resumed_release: !!opts.resumed,
      verifier: "on-chain tx-receipt verification (USDC Transfer event parsed from the settlement receipt, public RPCs)",
      audit_depth: "EIP-712 signer recovery + authorization field checks + durable nonce state (STATE KV) + payer screened against OFAC SDN digital-currency snapshot + ON-CHAIN settlement receipt verification (USDC Transfer event parsed); facilitator NOT used (self-facilitated)",
      released_bytes: REPORT_MD.length,
    }, "success", "post_execution", { authorization_record_id: rec.pre_record_id || null });
    rec.status = "settled";
    rec.settlement = settlement;
    rec.settled_at = nowIso();
    rec.released_at = rec.settled_at;
    rec.replay_count = 0;
    await noncePut(nonceHex, rec); // blocker 1: the nonce records at release-COMPLETION

    // TEST HOOK 2 — kill after the settled-write, before the response (crash
    // window 2); the retry with the same proof MUST deliver (replay path).
    if (String(env().CQL_FAIL_RELEASE) === "2") {
      throw new Error("CQL_FAIL_RELEASE=2 injected: release leg killed after the settled-write (crash window 2)");
    }
    receipt = {
      success: true, network: CONFIG.NETWORK, payer: signer, payTo: CONFIG.PAY_TO,
      value: String(auth.value), nonce: nonceHex, txHash,
      resumed_release: !!opts.resumed,
      audit: post.action_detail.audit_depth,
      aat: { aat_record_id: post.record_id, pre_record_id: rec.pre_record_id || null, authorization_record_id: rec.pre_record_id || null },
    };
  }
  return new Response(REPORT_MD, {
    status: 200,
    headers: {
      "Content-Type": "text/markdown; charset=utf-8",
      "X-PAYMENT-RESPONSE": JSON.stringify(receipt),
    },
  });
}

async function handlePayment(hdr) {
  let outer;
  try {
    outer = JSON.parse(atob(hdr));
  } catch (exc) {
    return paymentRequired(`X-PAYMENT header not valid base64 JSON: ${exc}`);
  }
  if (!outer || typeof outer !== "object" || Array.isArray(outer)) {
    return paymentRequired("X-PAYMENT payload must be a JSON object");
  }
  if (outer.scheme !== "exact" || outer.network !== env().NETWORK) {
    return paymentRequired(`unsupported scheme/network: scheme=${JSON.stringify(outer.scheme)} network=${JSON.stringify(outer.network)}`);
  }
  if (outer.dryRun) {
    return paymentRequired("dry-run payments are not accepted on the live endpoint");
  }
  const payload = outer.payload && typeof outer.payload === "object" && !Array.isArray(outer.payload) ? outer.payload : {};
  const auth = payload.authorization && typeof payload.authorization === "object" ? payload.authorization : {};
  const signature = payload.signature;
  const txHash = payload.txHash;
  for (const field of ["from", "to", "value", "validAfter", "validBefore", "nonce"]) {
    if (!(field in auth)) return paymentRequired(`authorization missing field: ${field}`);
  }
  if (!signature || typeof signature !== "string") return paymentRequired("payload missing signature (65-byte hex)");
  if (!txHash || typeof txHash !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
    return paymentRequired("payload.txHash missing or malformed (expected 0x + 64 hex characters)");
  }

  // FAIL-CLOSED (PLAN §22): no durable state ⇒ no payments. A missing STATE
  // binding is a payer-loss hazard (releases could not resume after an
  // isolate death), so payments are refused, not degraded.
  if (!stateBinding()) {
    return json({
      error: "durable state binding (STATE KV) missing on this deployment — payment refused fail-closed",
      refusal_code: "CQL_NO_DURABLE_STATE",
      audit: "payer-safety law: payments require durable nonce + settlement state; the 402 quote remains available",
    }, 503);
  }

  // OFAC taint gate (P-2, born before charging) — presented payer screened first
  const taint = checkAddress(String(auth.from));
  if (taint.verdict === "sanctioned") {
    const rec = await emit("decision", {
      event: "payment_refused", refusal_code: "CQL_SANCTIONS_HIT",
      payer_presented: String(auth.from), match: taint.match,
      list_version: taint.list_version, screen_source: taint.source,
    }, "denied", "pre_execution");
    return json({
      error: "payer address is present on the OFAC SDN digital-currency list",
      refusal_code: "CQL_SANCTIONS_HIT", outcome: "denied", record_phase: "pre_execution",
      sanctions_match: taint.match, list_version: taint.list_version,
      screen_source: taint.source, aat_record_id: rec.record_id,
    }, 403);
  }

  // EIP-712 signer recovery (pure JS)
  let signer;
  try {
    signer = recoverPayer(
      { ...auth, from: String(auth.from), to: String(auth.to) },
      signature,
    );
  } catch (exc) {
    return paymentRequired(`EIP-712 recovery failed: ${exc}`);
  }
  const nonceHex = String(auth.nonce).toLowerCase();
  let fail = null;
  try {
    if (signer.toLowerCase() !== String(auth.from).toLowerCase()) fail = `signer ${signer} != authorization.from ${auth.from}`;
    else if (BigInt(auth.value) !== BigInt(env().MAX_AMOUNT_INT)) fail = `value ${auth.value} != maxAmountRequired ${env().MAX_AMOUNT_INT}`;
    else if (String(auth.to).toLowerCase() !== String(env().PAY_TO).toLowerCase()) fail = `authorization.to ${auth.to} != payTo ${env().PAY_TO}`;
  } catch (exc) {
    fail = `malformed authorization field: ${exc}`;
  }
  if (fail) return paymentRequired(fail);

  const pHash = await proofHash({ txHash, from: auth.from, to: auth.to, value: auth.value, validAfter: auth.validAfter, validBefore: auth.validBefore, nonce: nonceHex, signature });

  // ----------------------------------------------------- the state machine --
  // Payer-safety law: money moved ⇒ good delivered. The on-chain receipt is
  // the arbiter; KV state is the resume/idempotency layer.
  let rec = await nonceGet(nonceHex);
  if (rec && rec.settlement && rec.proof_hash === pHash) {
    // the money verifiably moved for THIS proof (settled, or a release that
    // died after settlement): deliver — regardless of the auth window (the
    // window governed the tx's execution, which already happened)
    return await serveRelease(auth, signer, nonceHex, txHash, rec.settlement,
      { rec, replay: rec.status === "settled", resumed: rec.status === "pending" });
  }
  if (rec && rec.status === "settled") {
    // settled with a DIFFERENT proof: on-chain the EIP-3009 nonce burned at
    // the settled execution — a different proof for this nonce cannot pay.
    await emit("decision", {
      event: "replay_refused", nonce: nonceHex, payer: signer,
      presented_proof: pHash, settled_proof: rec.proof_hash,
      detail: "nonce already settled with a different proof (replay rejected)",
    }, "denied", "pre_execution");
    return paymentRequired("nonce already settled with a different proof (replay rejected)");
  }
  if (rec && rec.status === "failed" && rec.proof_hash === pHash) {
    return paymentRequired(`this payment proof can never settle: ${rec.failed_reason}; start a new payment with a fresh nonce`);
  }
  // fresh proof (no record, or a record from a proof that never settled — the
  // payer may have re-broadcast the same authorization): the window gate
  // applies BEFORE claiming, but a proof that already moved money never
  // reaches this branch.
  const nowS = Math.floor(Date.now() / 1000);
  try {
    if (!(BigInt(auth.validBefore) > nowS && nowS > BigInt(auth.validAfter))) {
      return paymentRequired(`validity window violated: validAfter=${auth.validAfter} validBefore=${auth.validBefore} now=${nowS}`);
    }
  } catch (exc) {
    return paymentRequired(`malformed authorization field: ${exc}`);
  }

  const pre = await emit("decision", {
    intent: `release ${env().PRICE_USD} USDC (${env().NETWORK}) of the report at /report to payer ${signer}`,
    rail: "x402 self-facilitated, EIP-3009 TransferWithAuthorization",
    payer: signer, amount_raw: Number(auth.value), nonce: nonceHex, proof_hash: pHash,
    sanctions_screen: { verdict: taint.verdict, source: taint.source },
  }, "success", "pre_execution");

  // claim/refresh the pending tombstone BEFORE verification (blocker 1: the
  // in-flight nonce is "pending"; the retry with the same proof resumes). The
  // lease fields are operational metadata — the payer-safe law never blocks a
  // same-proof delivery on them.
  const claimed = {
    status: "pending", proof_hash: pHash, tx_hash: txHash.toLowerCase(),
    payer: signer, nonce: nonceHex,
    first_seen: rec?.first_seen || nowIso(), lease_expires: nowIso(),
    settlement: null, pre_record_id: pre.record_id, replay_count: 0,
  };
  if (rec && rec.pre_record_id && rec.proof_hash === pHash) claimed.pre_record_id = rec.pre_record_id;
  await noncePut(nonceHex, claimed);

  let settlement;
  try {
    settlement = await verifySettlementTx(txHash, auth);
  } catch (exc) {
    const retryable = exc instanceof SettlementRetryable;
    await emit("tool_response", {
      endpoint: "/report", event: "release_aborted", detail: String(exc),
      retryable, pre_record_id: pre.record_id,
      audit_depth: "settlement verification failed; release aborted; the payer's money has NOT been confirmed moved",
    }, "failure", "post_execution", { authorization_record_id: pre.record_id });
    if (retryable) {
      // not-found/propagating/RPC-outage: the same proof may settle on retry
      return tooEarly(`settlement not yet verifiable: ${exc}`, txHash);
    }
    // reverted or non-matching receipt: this proof can never deliver — mark
    // it failed so retries refuse fast without burning RPC calls
    claimed.status = "failed";
    claimed.failed_reason = String(exc);
    await noncePut(nonceHex, claimed);
    return paymentRequired(`settlement not verifiable: ${exc}`);
  }

  // durable money-moved marker (blocker 1: persisted BEFORE the release leg)
  claimed.settlement = settlement;
  await noncePut(nonceHex, claimed);

  // TEST HOOK 1 — kill after settlement, before completion (crash window 1);
  // the retry with the same proof MUST deliver (resume path).
  if (String(env().CQL_FAIL_RELEASE) === "1") {
    throw new Error("CQL_FAIL_RELEASE=1 injected: release leg killed after settlement persistence (crash window 1)");
  }

  return await serveRelease(auth, signer, nonceHex, txHash, settlement, { rec: claimed, replay: false, resumed: false });
}

// ------------------------------------------------------------- fetch handler -
export default {
  async fetch(request, cfEnv) {
    // wrangler.toml / deploy bindings override the built-in CONFIG at deploy time.
    // The binding parameter is named cfEnv — an `env` parameter would SHADOW the
    // module's env() accessor inside the handler body (caught live by the rite's
    // verification: /health 500 "env is not a function").
    _env = { ...CONFIG, ...(cfEnv || {}) };
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    try {
      if (path === "/health") {
        const bound = !!stateBinding();
        return json({
          status: "ok", chain: Number(env().CHAIN_ID), verifyingContract: env().USDC_ADDRESS,
          payTo: env().PAY_TO, network: String(env().NETWORK), asset: env().USDC_ADDRESS,
          price: env().PRICE_USD, maxAmountRequired: String(env().MAX_AMOUNT_REQUIRED),
          resource: env().RESOURCE,
          eip712_domain: { name: String(env().EIP712_DOMAIN_NAME || "USDC"), version: "2" },
          durable_state: bound ? "kv-bound" : "MISSING — payments fail-closed (CQL_NO_DURABLE_STATE)",
          law_check: {
            status: "v0.1 deterministic gates", evaluator: EVALUATOR_VERSION,
            no_llm: true, route: "POST /law-check",
            audit: "registration-field presence + principal-of-record presence + OFAC taint screen (embedded snapshot, deploy-time freshness) + receipt-chain hash linkage; depth named per verdict",
          },
          payer_safety: "money moved ⇒ good delivered: settlement persisted before release, nonce settled only at release-completion, same-proof retries resume or replay (PLAN §22 blockers)",
          isolate_notes: bound
            ? "nonce records + settlement records + receipt chain are STATE-KV durable (cross-isolate appends non-transactional, named); OFAC snapshot freshness is deploy-time"
            : "no STATE binding on this deployment: payments refuse fail-closed; receipts degrade to isolate memory",
          audit: "identity/config only - no cryptographic audit performed on /health",
        });
      }
      if (path === "/law-check" && request.method === "GET") {
        return json({
          endpoint: "POST /law-check", evaluator: EVALUATOR_VERSION, no_llm: true,
          payload: {
            agent_registration_url: "https://... (or inline `registration` object)",
            payment_addresses: ["0x..."],
            principal_claim: { name: "...", responsibility_url: "https://..." },
            receipt_chain_url: "https://... (optional; legacy or AAT-12 chain)",
          },
          verdict: "ERC-8004-aligned: response 0-100 (refusal class binary, depth-checked scored), verdict_class pass|fail|refused, named checks + audit_depth",
        });
      }
      if (path === "/law-check" && request.method === "POST") {
        let payload;
        try {
          payload = await request.json();
        } catch {
          return json({ error: "JSON object body required" }, 400);
        }
        const verdict = await evaluate(payload);
        const refused = verdict.verdict_class === "refused";
        const rec = await emit("decision", {
          event: "law_check_verdict", verdict_class: verdict.verdict_class,
          response: verdict.response, refusal_code: verdict.refusal_code || null,
          self_attested: verdict.self_attested, evaluator_version: verdict.evaluator_version,
          audit_depth: verdict.audit_depth,
        }, refused ? "denied" : "success", refused ? "pre_execution" : "concurrent");
        verdict.aat_record_id = rec.record_id;
        return json(verdict, 200);
      }
      if (path === "/stats") {
        // the demand-experiment funnel readout (PLAN §23): counts derived from the
        // same durable receipt chain the public chain publishes. Money-adjacent acts
        // and refusals are receipted; QUOTE requests are not (bot-noise law) —
        // request-level counts live in platform analytics.
        const head = await loadHead();
        const records = head.records || [];
        const releases = records.filter((r) => r.action_type === "tool_call" && r.action_detail?.endpoint === "/report");
        const gross = releases.reduce((n, r) => n + (r.action_detail?.amount_raw || 0), 0);
        const refusals = records.filter((r) => r.action_type === "decision" && (r.action_detail?.event === "payment_refused" || r.action_detail?.event === "replay_refused")).length;
        const replays = records.filter((r) => r.action_detail?.event === "replay_served").length;
        return json({
          funnel: {
            releases: releases.length,
            gross_usdc: (gross / 1e6).toFixed(2),
            refusals,
            idempotent_replays: replays,
            first_release: releases[0]?.timestamp || null,
            last_release: releases[releases.length - 1]?.timestamp || null,
          },
          receipt_chain: {
            records_in_head: records.length,
            archived_generations: head.generation_seq || 0,
            note: "archived generations are not summed here (named limit) — the estate's full record is the repo log + the on-chain anchor",
          },
          audit: "counts derived from the hash-chained receipt records only; no claim beyond the chain's contents; no quote-request counts (bot-noise law)",
        });
      }
      if (path === "/report" || path === "") {
        const hdr = request.headers.get("X-PAYMENT");
        if (!hdr) return paymentRequired("X-PAYMENT header required - accepted: exact scheme, base-sepolia, USDC (see accepts)");
        return await handlePayment(hdr);
      }
      return json({ error: "not found", routes: ["/health", "/law-check (GET/POST)", "/report", "/stats"] }, 404);
    } catch (exc) {
      return json({ error: `worker error: ${exc}`, audit: "unhandled exception surfaced honestly - no claim made" }, 500);
    }
  },
};
