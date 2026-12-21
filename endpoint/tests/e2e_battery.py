#!/usr/bin/env python3
"""T3 E2E battery — the full paid flow from an EXTERNAL vantage, LIVE on testnet.

Vantage: a fresh throwaway wallet (generated in-process, never written to
disk), a fresh process, the PUBLIC Worker URL. The crash-window failure arcs
(release-killed-after-settlement -> retry delivers) are proven deterministically
in tests/mainnet_battery.mjs (B3.1-B3.4, fail-injection hooks) — this battery
proves the wire + chain + durable-state legs live, and the crash-window
evidence COMPOSES with it. Named per the two-audiences law.

Checks:
  E0  the public /health is 200 and names durable_state kv-bound + payer_safety
  E0b the public /report 402 quote carries the x402 accepts block
  E1  fresh wallet: funded internally (merchant USDC via EIP-3009, client gas)
      -> 402 -> broadcast transferWithAuthorization -> X-PAYMENT -> 200 with a
      linked pre/post receipt -> the report saved
  E2  the SAME proof re-presented live -> 200 idempotent_replay (payer-retry-
      delivers on the public surface)
  E3  a re-signed authorization with the SAME nonce (different proof) -> 402
      replay rejected (live replay-attack refusal)
  E4  malformed X-PAYMENT live -> 402 (the boundary holds on the public surface)
  E5  an OFAC-listed payer live -> 403 CQL_SANCTIONS_HIT pre-execution

$0 spend: testnet only; the fresh wallet is funded from the estate's own
treasury wallets (no faucets, no purchases). Run:
  ../.venv/Scripts/python.exe -I endpoint/tests/e2e_battery.py
"""
import base64
import json
import os
import sys
import time
from pathlib import Path

import requests
from eth_account import Account
from eth_account.messages import encode_typed_data
from hexbytes import HexBytes
from web3 import Web3

HERE = Path(__file__).resolve().parent  # endpoint/tests
REPO = HERE.parent.parent               # the repo root
KEYS = REPO.parent / ".keys"            # D:/NEXUS/tmp/20261221-wild-test/.keys — OUTSIDE the repo
sys.path.insert(0, str(REPO / "endpoint"))

PUBLIC = "https://cqlabs-agents-economy.cqlabs.workers.dev"
RPC = "https://sepolia.base.org"
CHAIN_ID = 84532
USDC = Web3.to_checksum_address("0x036CbD53842c5426634e7929541eC2318f3dCF7e")
PRICE_RAW = 1_500_000
OFAC = json.loads((HERE.parent / "data" / "ofac_digital_currency_addresses.json").read_text(encoding="utf-8"))
LISTED_ETH = Web3.to_checksum_address(next(a["address"] for a in OFAC["addresses"] if a["symbol"] == "ETH"))

DOMAIN = {"name": "USDC", "version": "2", "chainId": CHAIN_ID, "verifyingContract": USDC}
TYPES = {"TransferWithAuthorization": [
    {"name": "from", "type": "address"}, {"name": "to", "type": "address"},
    {"name": "value", "type": "uint256"}, {"name": "validAfter", "type": "uint256"},
    {"name": "validBefore", "type": "uint256"}, {"name": "nonce", "type": "bytes32"},
]}
USDC_ABI = [
    {"constant": True, "inputs": [{"name": "account", "type": "address"}], "name": "balanceOf",
     "outputs": [{"type": "uint256"}], "stateMutability": "view", "type": "function"},
    {"constant": False, "stateMutability": "nonpayable", "type": "function", "name": "transferWithAuthorization",
     "inputs": [{"name": "from", "type": "address"}, {"name": "to", "type": "address"},
                {"name": "value", "type": "uint256"}, {"name": "validAfter", "type": "uint256"},
                {"name": "validBefore", "type": "uint256"}, {"name": "nonce", "type": "bytes32"},
                {"name": "v", "type": "uint8"}, {"name": "r", "type": "bytes32"}, {"name": "s", "type": "bytes32"}]},
]

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f": {detail}" if detail else ""), flush=True)


def log(msg):
    print(f"[e2e] {time.strftime('%H:%M:%SZ', time.gmtime())} {msg}", flush=True)


def b64_header(obj):
    return base64.b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode()


def main() -> int:
    w3 = Web3(Web3.HTTPProvider(RPC, request_kwargs={"timeout": 30}))
    if not w3.is_connected():
        print("FATAL: cannot reach the testnet RPC")
        return 2
    usdc = w3.eth.contract(address=USDC, abi=USDC_ABI)

    merchant = Account.from_key((KEYS / "receive-private.key").read_text(encoding="utf-8").strip())
    gasman = Account.from_key((KEYS / "client-private.key").read_text(encoding="utf-8").strip())
    fresh = Account.create()  # the external vantage's wallet — never persisted
    m_usdc = usdc.functions.balanceOf(merchant.address).call()
    g_eth = w3.eth.get_balance(gasman.address)
    log(f"merchant USDC={m_usdc / 1e6:.2f}  gasman ETH={g_eth / 1e18:.6f}  fresh={fresh.address}")

    # ---- E0: the public health -----------------------------------------------
    r = requests.get(f"{PUBLIC}/health", timeout=30)
    h = r.json() if r.status_code == 200 else {}
    check("E0 public /health 200 + durable_state kv-bound + payer_safety named",
          r.status_code == 200 and h.get("durable_state") == "kv-bound" and "payer_safety" in h,
          f"status={r.status_code} durable={h.get('durable_state')}")

    # ---- E0b: the public quote ------------------------------------------------
    r = requests.get(f"{PUBLIC}/report", timeout=30)
    q = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
    acc = (q.get("accepts") or [{}])[0]
    check("E0b public 402 quote carries the x402 accepts block",
          r.status_code == 402 and q.get("x402Version") == 1 and acc.get("scheme") == "exact"
          and acc.get("network") == "base-sepolia" and acc.get("maxAmountRequired") == "1500000",
          f"status={r.status_code} amount={acc.get('maxAmountRequired')}")

    if r.status_code != 402 or m_usdc < PRICE_RAW or g_eth <= 0:
        print("FATAL: preconditions unmet (quote/merchant USDC/gasman ETH) — battery aborted, nothing spent")
        return 3

    # ---- E1 funding: merchant -> fresh (USDC), gasman -> fresh (gas) ----------
    gas_tx = {"from": gasman.address, "to": fresh.address, "value": w3.to_wei(0.00005, "ether"),
              "nonce": w3.eth.get_transaction_count(gasman.address),
              "gas": 21000, "maxFeePerGas": w3.to_wei(0.2, "gwei"), "maxPriorityFeePerGas": w3.to_wei(0.01, "gwei"),
              "chainId": CHAIN_ID}
    signed = gasman.sign_transaction(gas_tx)
    raw = getattr(signed, "raw_transaction", None) or getattr(signed, "rawTransaction")
    h1 = w3.eth.send_raw_transaction(raw)
    rc1 = w3.eth.wait_for_transaction_receipt(h1, timeout=120)
    log(f"funding gas tx: {HexBytes(h1).hex()} status={rc1.status}")

    now = int(time.time())
    auth = {"from": merchant.address, "to": fresh.address, "value": PRICE_RAW,
            "validAfter": now - 60, "validBefore": now + 900, "nonce": os.urandom(32)}
    m_signed = Account.sign_message(encode_typed_data(DOMAIN, TYPES, auth), private_key=merchant.key)
    v = m_signed.signature[64]
    fund_tx = usdc.functions.transferWithAuthorization(
        auth["from"], auth["to"], auth["value"], auth["validAfter"], auth["validBefore"],
        auth["nonce"], v, bytes(m_signed.signature[0:32]), bytes(m_signed.signature[32:64]),
    ).build_transaction({"from": gasman.address, "nonce": w3.eth.get_transaction_count(gasman.address),
                         "maxFeePerGas": w3.to_wei(0.2, "gwei"),
                         "maxPriorityFeePerGas": w3.to_wei(0.01, "gwei"), "chainId": CHAIN_ID})
    signed2 = gasman.sign_transaction(fund_tx)
    raw2 = getattr(signed2, "raw_transaction", None) or getattr(signed2, "rawTransaction")
    h2 = w3.eth.send_raw_transaction(raw2)
    rc2 = w3.eth.wait_for_transaction_receipt(h2, timeout=120)
    fresh_usdc = usdc.functions.balanceOf(fresh.address).call()
    log(f"funding USDC tx: {HexBytes(h2).hex()} status={rc2.status} fresh USDC={fresh_usdc / 1e6:.2f}")
    check("E1a the fresh wallet funded from the estate's own treasury (no faucets)",
          rc1.status == 1 and rc2.status == 1 and fresh_usdc >= PRICE_RAW,
          f"fresh={fresh.address} usdc={fresh_usdc}")

    # ---- E1: the paid flow ------------------------------------------------------
    now = int(time.time())
    pay_auth = {"from": fresh.address, "to": Web3.to_checksum_address(acc["payTo"]),
                "value": int(acc["maxAmountRequired"]), "validAfter": now - 60,
                "validBefore": now + 600, "nonce": os.urandom(32)}
    pay_signed = Account.sign_message(encode_typed_data(DOMAIN, TYPES, pay_auth), private_key=fresh.key)
    v = pay_signed.signature[64]
    pay_tx = usdc.functions.transferWithAuthorization(
        pay_auth["from"], pay_auth["to"], pay_auth["value"], pay_auth["validAfter"], pay_auth["validBefore"],
        pay_auth["nonce"], v, bytes(pay_signed.signature[0:32]), bytes(pay_signed.signature[32:64]),
    ).build_transaction({"from": fresh.address, "nonce": w3.eth.get_transaction_count(fresh.address),
                         "maxFeePerGas": w3.to_wei(0.2, "gwei"),
                         "maxPriorityFeePerGas": w3.to_wei(0.01, "gwei"), "chainId": CHAIN_ID})
    signed3 = fresh.sign_transaction(pay_tx)
    raw3 = getattr(signed3, "raw_transaction", None) or getattr(signed3, "rawTransaction")
    txh = w3.eth.send_raw_transaction(raw3)
    tx_hash_str = "0x" + bytes(txh).hex()  # this venv's HexBytes.hex() drops the 0x prefix
    rc3 = w3.eth.wait_for_transaction_receipt(txh, timeout=120)
    check("E1b the fresh wallet's payment mined on-chain", rc3.status == 1,
          f"tx={tx_hash_str} explorer=https://sepolia.basescan.org/tx/{tx_hash_str}")

    payload = {"signature": pay_signed.signature.hex(), "authorization": {
        "from": pay_auth["from"], "to": pay_auth["to"], "value": str(pay_auth["value"]),
        "validAfter": str(pay_auth["validAfter"]), "validBefore": str(pay_auth["validBefore"]),
        "nonce": "0x" + bytes(pay_auth["nonce"]).hex()}, "txHash": tx_hash_str}
    outer = {"x402Version": 1, "scheme": "exact", "network": "base-sepolia", "payload": payload}
    hdr = b64_header(outer)

    released = None
    for attempt in range(10):  # 425 retry loop: the receipt may propagate slowly
        r2 = requests.get(f"{PUBLIC}/report", headers={"X-PAYMENT": hdr}, timeout=150)
        if r2.status_code == 200:
            released = r2
            break
        body = r2.json() if "json" in r2.headers.get("content-type", "") else {}
        log(f"attempt {attempt + 1}: status={r2.status_code} body={r2.text[:200]}")
        if r2.status_code == 425 and body.get("retryable"):
            log(f"425 retryable (attempt {attempt + 1}): {str(body.get('error'))[:80]} — retrying the SAME proof")
            time.sleep(3)
            continue
        break
    rec = json.loads(released.headers.get("X-PAYMENT-RESPONSE") or "null") if released else None
    check("E1c the public endpoint releases to the fresh wallet (200 + linked pre/post receipt)",
          released is not None and rec and rec.get("success") and rec.get("txHash") == tx_hash_str.lower()
          and rec.get("aat", {}).get("pre_record_id") == rec.get("aat", {}).get("authorization_record_id")
          and rec.get("aat", {}).get("aat_record_id"),
          f"status={released.status_code if released else '?'} replay={rec.get('idempotent_replay') if rec else None}")
    save_dir = REPO.parent / "received" / "e2e-fresh-wallet"
    save_dir.mkdir(parents=True, exist_ok=True)
    if released is not None:
        (save_dir / "agents-with-money-v0.md").write_text(released.text, encoding="utf-8")
    check("E1d the report bytes received and saved", released is not None and len(released.text) > 1000,
          f"{len(released.text) if released else 0} bytes -> {save_dir}")

    # ---- E2: payer-retry-delivers (live) --------------------------------------
    r3 = requests.get(f"{PUBLIC}/report", headers={"X-PAYMENT": hdr}, timeout=60)
    rec3 = json.loads(r3.headers.get("X-PAYMENT-RESPONSE") or "null") if r3.status_code == 200 else None
    check("E2 the SAME proof re-presented live -> 200 idempotent_replay (money moved => good delivered)",
          r3.status_code == 200 and rec3 and rec3.get("idempotent_replay") is True,
          f"status={r3.status_code}")

    # ---- E3: live replay-attack refusal ---------------------------------------
    now2 = int(time.time())
    auth3 = {**pay_auth, "validAfter": now2 - 59, "validBefore": now2 + 600}  # same nonce, different window
    s3 = Account.sign_message(encode_typed_data(DOMAIN, TYPES, auth3), private_key=fresh.key)
    payload3 = {"signature": s3.signature.hex(), "authorization": {
        "from": auth3["from"], "to": auth3["to"], "value": str(auth3["value"]),
        "validAfter": str(auth3["validAfter"]), "validBefore": str(auth3["validBefore"]),
        "nonce": "0x" + bytes(auth3["nonce"]).hex()}, "txHash": tx_hash_str}
    hdr3 = b64_header({"x402Version": 1, "scheme": "exact", "network": "base-sepolia", "payload": payload3})
    r4 = requests.get(f"{PUBLIC}/report", headers={"X-PAYMENT": hdr3}, timeout=60)
    body4 = r4.json() if "json" in r4.headers.get("content-type", "") else {}
    check("E3 a re-signed proof for the SETTLED nonce -> 402 replay rejected (live)",
          r4.status_code == 402 and "different proof" in str(body4.get("error", "")),
          f"status={r4.status_code}")

    # ---- E4: the hostile boundary holds live ----------------------------------
    r5 = requests.get(f"{PUBLIC}/report", headers={"X-PAYMENT": "!!!not-base64!!!"}, timeout=60)
    check("E4 malformed X-PAYMENT live -> 402 (never a 5xx)", r5.status_code == 402, f"status={r5.status_code}")

    # ---- E5: the sanctions refusal is live ------------------------------------
    now5 = int(time.time())
    auth5 = {"from": LISTED_ETH, "to": Web3.to_checksum_address(acc["payTo"]),
             "value": PRICE_RAW, "validAfter": now5 - 60, "validBefore": now5 + 600, "nonce": os.urandom(32)}
    s5 = Account.sign_message(encode_typed_data(DOMAIN, TYPES, auth5), private_key=fresh.key)
    payload5 = {"signature": s5.signature.hex(), "authorization": {
        "from": auth5["from"], "to": auth5["to"], "value": str(auth5["value"]),
        "validAfter": str(auth5["validAfter"]), "validBefore": str(auth5["validBefore"]),
        "nonce": "0x" + bytes(auth5["nonce"]).hex()}, "txHash": "0x" + os.urandom(32).hex()}
    hdr5 = b64_header({"x402Version": 1, "scheme": "exact", "network": "base-sepolia", "payload": payload5})
    r6 = requests.get(f"{PUBLIC}/report", headers={"X-PAYMENT": hdr5}, timeout=60)
    body6 = r6.json() if "json" in r6.headers.get("content-type", "") else {}
    check("E5 OFAC-listed payer live -> 403 CQL_SANCTIONS_HIT pre-execution",
          r6.status_code == 403 and body6.get("refusal_code") == "CQL_SANCTIONS_HIT"
          and body6.get("record_phase") == "pre_execution", f"status={r6.status_code}")

    failed = [x for x in RESULTS if not x[1]]
    print(f"\ne2e battery: {len(RESULTS) - len(failed)}/{len(RESULTS)} green"
          + (f" — FAILURES: {[f[0] for f in failed]}" if failed else ""))
    print(f"cost basis: {int(rc3.gasUsed) * int(pay_tx['maxFeePerGas']) / 1e18:.8f} ETH gas + "
          f"{PRICE_RAW / 1e6:.2f} USDC (Base Sepolia testnet; fiat $0.00)")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
