#!/usr/bin/env python3
"""Patch worker.js: tx-receipt verification replaces the baseline-delta design."""
import pathlib

p = pathlib.Path(__file__).parent / "worker.js"
t = p.read_text(encoding="utf-8")

verifier = '''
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

'''

anchor = "async function handlePayment(hdr) {"
assert anchor in t, "handlePayment not found"
idx = t.index(anchor)
t = t[:idx] + verifier + t[idx:]

old_block = (
    '  if (sessionState.settledBaseline === null) {\n'
    '    try {\n'
    '      sessionState.settledBaseline = await usdcBalanceRaw();\n'
    '    } catch (exc) {\n'
    '      return paymentRequired(`cannot reach chain for baseline: ${exc}`);\n'
    '    }\n'
    '  }\n'
    '  const [ok, detail] = await settleOnChain(BigInt(auth.value));\n'
    '  if (!ok) {\n'
    '    await emit("tool_response", {\n'
    '      endpoint: "/report", event: "release_aborted", detail,\n'
    '      pre_record_id: pre.record_id, audit_depth: "balance-delta poll failed; release aborted",\n'
    '    }, "failure", "post_execution", { authorization_record_id: pre.record_id });\n'
    '    return paymentRequired(detail);\n'
    '  }'
)
new_block = (
    '  // settlement verification: the payment proof is the on-chain transaction\n'
    '  // receipt itself (x402-v2 transaction-proof shape) — no baseline, no delta.\n'
    '  let settlement;\n'
    '  try {\n'
    '    settlement = await verifySettlementTx(txHash, auth);\n'
    '  } catch (exc) {\n'
    '    await emit("tool_response", {\n'
    '      endpoint: "/report", event: "release_aborted", detail: String(exc),\n'
    '      pre_record_id: pre.record_id, audit_depth: "settlement verification failed; release aborted",\n'
    '    }, "failure", "post_execution", { authorization_record_id: pre.record_id });\n'
    '    return paymentRequired(`settlement not verifiable: ${exc}`);\n'
    '  }\n'
    '  const detail = `settlement verified on-chain: tx ${txHash} (block ${settlement.block}), USDC Transfer to ${CONFIG.PAY_TO} observed in the receipt logs`;'
)
assert old_block in t, "the baseline/settle block not found"
t = t.replace(old_block, new_block)

t = t.replace(
    'verifier: "on-chain USDC balance-delta poll (>= 1500000 raw, 90s window, public RPC)",',
    'verifier: "on-chain tx-receipt verification (USDC Transfer event parsed from the settlement receipt, public RPCs)",')
t = t.replace(
    'audit_depth: "EIP-712 signer recovery + authorization field checks + nonce replay set + payer screened against OFAC SDN digital-currency snapshot + ON-CHAIN USDC balance-delta poll; tx receipt NOT parsed, facilitator NOT used (self-facilitated)",',
    'audit_depth: "EIP-712 signer recovery + authorization field checks + nonce replay set + payer screened against OFAC SDN digital-currency snapshot + ON-CHAIN settlement receipt verification (USDC Transfer event parsed); facilitator NOT used (self-facilitated)",')

p.write_text(t, encoding="utf-8")
print("patched: tx-receipt verification replaces the baseline-delta design")
