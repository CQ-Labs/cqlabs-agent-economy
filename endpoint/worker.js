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
// Honest isolate limitations (also in README):
//   - the receipt chain, the nonce-replay set, and the settlement baseline are
//     per-isolate globals — an isolate eviction resets them. Persistence
//     requires a KV binding (named follow-up; none was created in this build).
//   - the OFAC snapshot is embedded (ofac_snapshot.generated.js); snapshot
//     freshness is a deploy-time property. Runtime re-fetch of the 5.8 MB SDN
//     export would exceed Worker CPU limits; KV + cron is the named follow-up.
//   - EIP-712 signer recovery uses a self-contained pure-JS keccak256 +
//     secp256k1 ecrecover (Web Crypto has no secp256k1). Validated against
//     eth_account-generated vectors: endpoint/tests/eip712_vectors.json +
//     endpoint/worker.test.js (`node endpoint/worker.test.js`); the vectors
//     were cross-validated in a live browser JS engine at build time.
//   - the settlement leg polls the public RPC for the receive address's USDC
//     balance delta (same pattern as server.py) — the 90s window bumps against
//     Worker wall-clock guidance; a facilitator/Durable Object is the named
//     production follow-up.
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
  RESOURCE: "https://agents.cqlabs.co/report",
  SETTLE_TIMEOUT_MS: 90_000,
  POLL_INTERVAL_MS: 2_000,
  AGENT_ID: "urn:cq-labs:agent:authority-endpoint",
  AGENT_VERSION: "0.1.0",
  PRINCIPAL: {
    principal_type: "organization",
    principal_id: "CQ Labs",
    authority_ref: "https://github.com/CQ-Labs/cqlabs-agent-economy",
  },
};

const EIP712_DOMAIN = {
  name: "USDC", // on-chain verified 2026-12-21 (see server.py note): NOT "USD Coin"
  version: "2",
  chainId: CONFIG.CHAIN_ID,
  verifyingContract: CONFIG.USDC_ADDRESS,
};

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
  const digest = eip712Digest(EIP712_DOMAIN, null, {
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

// --------------------------------------------------- AAT receipts (isolate) --
// In-memory generation, spliced to AAT_TAIL_HASH at genesis. Per-isolate:
// eviction loses it (named honestly; KV binding is the persistence follow-up).
const receiptState = { records: [], session_id: null }; // lazy-init: random is banned in global scope

function aatRecord(seq, actionType, actionDetail, outcome, recordPhase, parentId, prevHash, extra) {
  if (!receiptState.session_id) receiptState.session_id = crypto.randomUUID();
  const rec = {
    record_id: crypto.randomUUID(),
    timestamp: new Date().toISOString().replace(/\.(\d{3})\d*Z$/, ".$1Z"),
    agent_id: CONFIG.AGENT_ID,
    principal: CONFIG.PRINCIPAL,
    agent_version: CONFIG.AGENT_VERSION,
    session_id: receiptState.session_id,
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
export async function emit(actionType, actionDetail, outcome, recordPhase = "concurrent", extra = {}) {
  const prev = receiptState.records[receiptState.records.length - 1] || null;
  const seq = prev ? prev.sequence_number + 1 : 0;
  let tail = null;
  if (!prev) {
    tail = {
      prev_generation_id: env().AAT_TAIL_GENERATION || "cqlabs-aat-gen2",
      tail_record_hash: env().AAT_TAIL_HASH || null,
    };
  }
  const rec = aatRecord(seq, actionType, actionDetail, outcome, recordPhase,
    prev ? prev.record_id : null, prev ? prev.record_hash : null, tail ? { prior_generation_tail: tail } : {});
  rec.record_hash = await sha256Hex(enc.encode(jcs(rec)));
  receiptState.records.push(rec);
  return rec;
}

// ------------------------------------------------- isolate session state -----
// Flask equivalents: the nonce-replay set and the settlement baseline, as
// per-isolate globals (eviction resets them — named honestly everywhere).
const sessionState = { seenNonces: new Set(), settledBaseline: null };
let _env = null;
function env() { return _env || CONFIG; }

// ------------------------------------------------------------ http helpers ---
function json(body, status = 200) {
  return new Response(JSON.stringify(body, null, 2) + "\n", {
    status,
    headers: { "Content-Type": "application/json" },
  });
}
function paymentRequired(error) {
  return json({
    x402Version: 1,
    error,
    accepts: [{
      scheme: "exact", network: CONFIG.NETWORK,
      maxAmountRequired: CONFIG.MAX_AMOUNT_REQUIRED,
      payTo: CONFIG.PAY_TO, asset: CONFIG.USDC_ADDRESS, resource: CONFIG.RESOURCE,
      description: "reports/agents-with-money-v0.md - estate-authored analysis of agents with money; deterministic x402 testnet settlement",
      mimeType: "text/markdown",
      extra: { name: "USDC", version: "2" },
    }],
    audit: "402 price quote only - no verification performed on this request",
  }, 402);
}
const RPC_ENDPOINTS = [CONFIG.RPC_URL, "https://base-sepolia-rpc.publicnode.com", "https://base-sepolia.drpc.org", "https://base-sepolia.gateway.tenderly.co"];
async function usdcBalanceRaw() {
  const body = JSON.stringify({
    jsonrpc: "2.0", id: 1,
    method: "eth_call",
    params: [{ to: CONFIG.USDC_ADDRESS, data: "0x70a08231" + CONFIG.PAY_TO.slice(2).toLowerCase().padStart(64, "0") }, "latest"],
  });
  let lastErr = null;
  for (const rpc of RPC_ENDPOINTS) {
    try {
      const resp = await fetch(rpc, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body,
        signal: AbortSignal.timeout(15_000),
      });
      const j = await resp.json();
      if (j && j.result !== undefined) return BigInt(j.result);
      lastErr = new Error(JSON.stringify(j).slice(0, 200));
    } catch (exc) {
      lastErr = exc;
    }
  }
  throw new Error("all RPC endpoints failed; last: " + lastErr);
}
async function settleOnChain(value) {
  const deadline = Date.now() + CONFIG.SETTLE_TIMEOUT_MS;
  const target = sessionState.settledBaseline + value;
  let last = -1n;
  while (Date.now() < deadline) {
    try {
      last = await usdcBalanceRaw();
    } catch (exc) {
      await new Promise((r) => setTimeout(r, CONFIG.POLL_INTERVAL_MS));
      continue;
    }
    if (last >= target) {
      sessionState.settledBaseline = last;
      return [true, `balance delta observed on-chain: baseline ${sessionState.settledBaseline - value} -> ${last} (>= +${value})`];
    }
    await new Promise((r) => setTimeout(r, CONFIG.POLL_INTERVAL_MS));
  }
  return [false, `settlement NOT observed within ${CONFIG.SETTLE_TIMEOUT_MS / 1000}s: baseline ${sessionState.settledBaseline}, last observed ${last}, needed >= ${target}`];
}


// ------------------------------------------------ settlement verification ----
// x402-v2 transaction-proof shape: the payment proof is the on-chain
// transaction receipt itself — no baseline, no delta. The receipt is read
// from public RPCs and checked for the USDC Transfer event matching the
// authorization (from, to, value).
const TRANSFER_TOPIC = "0x" + Array.from(keccak256(new TextEncoder().encode("Transfer(address,address,uint256)"))).map((b) => b.toString(16).padStart(2, "0")).join("");

async function verifySettlementTx(txHash, auth) {
  const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getTransactionReceipt", params: [txHash] });
  let receipt = null;
  for (const rpc of RPC_ENDPOINTS) {
    try {
      const resp = await fetch(rpc, { method: "POST", headers: { "Content-Type": "application/json" }, body, signal: AbortSignal.timeout(15_000) });
      const j = await resp.json();
      if (j && j.result) { receipt = j.result; break; }
    } catch (exc) { /* next endpoint */ }
  }
  if (!receipt) throw new Error("the settlement receipt was not found on any public RPC — it may still be propagating; retry");
  if (String(receipt.status).toLowerCase() !== "0x1") throw new Error("the settlement tx reverted on-chain");
  const fromTopic = "0x" + String(auth.from).toLowerCase().replace(/^0x/, "").padStart(64, "0");
  const toTopic = "0x" + String(CONFIG.PAY_TO).toLowerCase().replace(/^0x/, "").padStart(64, "0");
  const valueHex = BigInt(CONFIG.MAX_AMOUNT_REQUIRED).toString(16).padStart(64, "0");
  const hit = (receipt.logs || []).find((l) =>
    l.address && l.address.toLowerCase() === CONFIG.USDC_ADDRESS.toLowerCase() &&
    l.topics && l.topics[0] === TRANSFER_TOPIC &&
    l.topics[1] && l.topics[1].toLowerCase() === fromTopic &&
    l.topics[2] && l.topics[2].toLowerCase() === toTopic &&
    BigInt("0x" + String(l.data).replace(/^0x/, "")) >= BigInt(CONFIG.MAX_AMOUNT_REQUIRED));
  if (!hit) throw new Error("no USDC Transfer event to the merchant matching the authorization was found in the settlement receipt");
  return { block: receipt.blockNumber, logIndex: hit.logIndex };
}

async function handlePayment(hdr) {
  let outer;
  try {
    outer = JSON.parse(atob(hdr));
  } catch (exc) {
    return paymentRequired(`X-PAYMENT header not valid base64 JSON: ${exc}`);
  }
  if (outer.scheme !== "exact" || outer.network !== CONFIG.NETWORK) {
    return paymentRequired(`unsupported scheme/network: scheme=${JSON.stringify(outer.scheme)} network=${JSON.stringify(outer.network)}`);
  }
  const payload = outer.payload || {};
  const auth = payload.authorization || {};
  const signature = payload.signature || "";
  const txHash = payload.txHash;
  for (const field of ["from", "to", "value", "validAfter", "validBefore", "nonce"]) {
    if (!(field in auth)) return paymentRequired(`authorization missing field: ${field}`);
  }
  if (!signature) return paymentRequired("payload missing signature");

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
  const now = Math.floor(Date.now() / 1000);
  const authTo = String(auth.to).toLowerCase();
  const nonceHex = String(auth.nonce).toLowerCase();
  let fail = null;
  if (signer.toLowerCase() !== String(auth.from).toLowerCase()) fail = `signer ${signer} != authorization.from ${auth.from}`;
  else if (BigInt(auth.value) !== BigInt(CONFIG.MAX_AMOUNT_INT)) fail = `value ${auth.value} != maxAmountRequired ${CONFIG.MAX_AMOUNT_INT}`;
  else if (authTo !== CONFIG.PAY_TO) fail = `authorization.to ${auth.to} != payTo ${CONFIG.PAY_TO}`;
  else if (!(BigInt(auth.validBefore) > now && now > BigInt(auth.validAfter))) fail = `validity window violated: validAfter=${auth.validAfter} validBefore=${auth.validBefore} now=${now}`;
  else if (sessionState.seenNonces.has(nonceHex)) fail = "nonce already seen (replay rejected)";
  if (fail) return paymentRequired(fail);
  sessionState.seenNonces.add(nonceHex);

  // settlement (live payments only — the Worker has no dry-run mode)
  const pre = await emit("decision", {
    intent: `release ${CONFIG.PRICE_USD} USDC (${CONFIG.NETWORK}) of the report at /report to payer ${signer}`,
    rail: "x402 self-facilitated, EIP-3009 TransferWithAuthorization",
    payer: signer, amount_raw: Number(auth.value), nonce: nonceHex,
    sanctions_screen: { verdict: taint.verdict, source: taint.source },
  }, "success", "pre_execution");
  // settlement verification: the payment proof is the on-chain transaction
  // receipt itself (x402-v2 transaction-proof shape) — no baseline, no delta.
  let settlement;
  try {
    settlement = await verifySettlementTx(txHash, auth);
  } catch (exc) {
    await emit("tool_response", {
      endpoint: "/report", event: "release_aborted", detail: String(exc),
      pre_record_id: pre.record_id, audit_depth: "settlement verification failed; release aborted",
    }, "failure", "post_execution", { authorization_record_id: pre.record_id });
    return paymentRequired(`settlement not verifiable: ${exc}`);
  }
  const detail = `settlement verified on-chain: tx ${txHash} (block ${settlement.block}), USDC Transfer to ${CONFIG.PAY_TO} observed in the receipt logs`;
  const post = await emit("tool_call", {
    endpoint: "/report", network: CONFIG.NETWORK, asset: CONFIG.USDC_ADDRESS,
    payer: signer, amount_raw: Number(auth.value), nonce: nonceHex, tx_hash: txHash,
    verifier: "on-chain tx-receipt verification (USDC Transfer event parsed from the settlement receipt, public RPCs)",
    audit_depth: "EIP-712 signer recovery + authorization field checks + nonce replay set + payer screened against OFAC SDN digital-currency snapshot + ON-CHAIN settlement receipt verification (USDC Transfer event parsed); facilitator NOT used (self-facilitated)",
    released_bytes: REPORT_MD.length,
  }, "success", "post_execution", { authorization_record_id: pre.record_id });

  const receipt = {
    success: true, network: CONFIG.NETWORK, payer: signer, payTo: CONFIG.PAY_TO,
    value: String(auth.value), nonce: nonceHex, txHash,
    dryRun: false,
    audit: post.action_detail.audit_depth,
    aat: { aat_record_id: post.record_id, pre_record_id: pre.record_id, authorization_record_id: pre.record_id },
  };
  return new Response(REPORT_MD, {
    status: 200,
    headers: {
      "Content-Type": "text/markdown; charset=utf-8",
      "X-PAYMENT-RESPONSE": JSON.stringify(receipt),
    },
  });
}

// ------------------------------------------------------------- fetch handler -
export default {
  async fetch(request, env) {
    // wrangler.toml [vars] override the built-in CONFIG at deploy time
    _env = { ...CONFIG, ...(env || {}) };
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    try {
      if (path === "/health") {
        return json({
          status: "ok", chain: CONFIG.CHAIN_ID, verifyingContract: CONFIG.USDC_ADDRESS,
          payTo: CONFIG.PAY_TO, network: CONFIG.NETWORK, asset: CONFIG.USDC_ADDRESS,
          price: CONFIG.PRICE_USD, maxAmountRequired: CONFIG.MAX_AMOUNT_REQUIRED,
          resource: CONFIG.RESOURCE,
          law_check: {
            status: "v0.1 deterministic gates", evaluator: EVALUATOR_VERSION,
            no_llm: true, route: "POST /law-check",
            audit: "registration-field presence + principal-of-record presence + OFAC taint screen (embedded snapshot, deploy-time freshness) + receipt-chain hash linkage; depth named per verdict",
          },
          isolate_notes: "receipt chain + nonce set + settlement baseline are per-isolate (eviction resets); OFAC snapshot freshness is deploy-time",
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
      if (path === "/report" || path === "") {
        const hdr = request.headers.get("X-PAYMENT");
        if (!hdr) return paymentRequired("X-PAYMENT header required - accepted: exact scheme, base-sepolia, USDC (see accepts)");
        return await handlePayment(hdr);
      }
      return json({ error: "not found", routes: ["/health", "/law-check (GET/POST)", "/report"] }, 404);
    } catch (exc) {
      return json({ error: `worker error: ${exc}`, audit: "unhandled exception surfaced honestly - no claim made" }, 500);
    }
  },
};
