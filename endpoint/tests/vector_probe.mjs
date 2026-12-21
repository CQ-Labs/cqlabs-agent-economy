// vector probe — validates worker.js crypto against the eth_account reference
// vectors, returning results as data (for node_repl)
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
const { keccak256, recoverPayer } = await import(new URL("../worker.js", import.meta.url).href);
const vectors = JSON.parse(readFileSync(join(HERE, "eip712_vectors.json"), "utf-8"));
const enc = new TextEncoder();
const bytesToHex = (b) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const hexToBytes = (hex) => { const h = hex.replace(/^0x/, ""); const out = new Uint8Array(h.length / 2); for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16); return out; };

export function vectorsCheck() {
  const out = [];
  out.push({ name: "keccak('')", ok: bytesToHex(keccak256(new Uint8Array(0))) === vectors.keccak_references.empty });
  out.push({ name: "keccak('abc')", ok: bytesToHex(keccak256(enc.encode("abc"))) === vectors.keccak_references.abc });
  out.push({ name: "keccak(long)", ok: bytesToHex(keccak256(hexToBytes(vectors.keccak_references.long_input_hex))) === vectors.keccak_references.long });
  let recOk = 0, recN = 0;
  for (const v of vectors.vectors) {
    recN++;
    try {
      const got = recoverPayer(v.authorization, v.signature);
      if (got === v.expected_signer) recOk++;
      else out.push({ name: `recover ${v.label}`, ok: false, detail: `got ${got}` });
    } catch (e) { out.push({ name: `recover ${v.label}`, ok: false, detail: String(e) }); }
  }
  out.push({ name: `ecrecover vectors (${recOk}/${recN})`, ok: recOk === recN });
  return out;
}
