#!/usr/bin/env python3
"""Payment fixtures for the mainnet battery (mainnet_battery.mjs).

The JS battery cannot sign (the signing reference is the Python stack), so
this generator builds every scenario the battery drives: throwaway keys sign
EIP-712 TransferWithAuthorization authorizations over the USDC domain, and
each scenario carries the on-chain receipt its txHash will return from the
battery's RPC stub.

Throwaway keys ONLY — the .keys/ wallets are never read. The fixture file
holds public material alone (authorizations, signatures, receipt shapes).
Windows are relative to generation time; regenerate immediately before each
battery run (the runner does this).
"""
import json
import os
import sys
import time
from pathlib import Path

from eth_account import Account
from eth_account.messages import encode_typed_data

HERE = Path(__file__).parent
OUT = HERE / "payment_fixtures.json"
OFAC = json.loads((HERE.parent / "data" / "ofac_digital_currency_addresses.json").read_text(encoding="utf-8"))
LISTED_ETH = next(a["address"] for a in OFAC["addresses"] if a["symbol"] == "ETH")

USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
CHAIN_ID = 84532
PAY_TO = "0xeDCA4915a753bd634dDA143A06FeBb26DD493320"
PRICE_RAW = 1_500_000

from eth_utils import keccak  # noqa: E402
TRANSFER_TOPIC = "0x" + keccak(b"Transfer(address,address,uint256)").hex()

DOMAIN = {"name": "USDC", "version": "2", "chainId": CHAIN_ID, "verifyingContract": USDC}
TYPES = {"TransferWithAuthorization": [
    {"name": "from", "type": "address"}, {"name": "to", "type": "address"},
    {"name": "value", "type": "uint256"}, {"name": "validAfter", "type": "uint256"},
    {"name": "validBefore", "type": "uint256"}, {"name": "nonce", "type": "bytes32"},
]}


def pad_addr(a: str) -> str:
    return "0x" + a.lower().replace("0x", "").rjust(64, "0")


def ok_receipt(payer: str, value: int, block: int) -> dict:
    return {
        "status": "0x1",
        "blockNumber": hex(block),
        "logs": [{
            "address": USDC,
            "topics": [TRANSFER_TOPIC, pad_addr(payer), pad_addr(PAY_TO)],
            "data": "0x" + format(value, "064x"),
            "logIndex": "0x0",
        }],
    }


def foreign_receipt(payer: str, block: int) -> dict:
    other = Account.create().address
    return {
        "status": "0x1",
        "blockNumber": hex(block),
        "logs": [{
            "address": USDC,
            "topics": [TRANSFER_TOPIC, pad_addr(payer), pad_addr(other)],
            "data": "0x" + format(PRICE_RAW, "064x"),
            "logIndex": "0x0",
        }],
    }


def main() -> int:
    now = int(time.time())
    keys = {name: Account.create() for name in ("payerA", "payerB", "payerT", "forger")}
    receipts: dict[str, dict] = {}
    scenarios: dict[str, dict] = {}
    block = 0x7470000

    def tx() -> str:
        return "0x" + os.urandom(32).hex()

    def sign(scen_key: str, auth: dict, from_override: str | None = None) -> dict:
        acct = keys[scen_key]
        a = {**auth, "from": from_override or acct.address}
        signed = Account.sign_message(encode_typed_data(DOMAIN, TYPES, a), private_key=acct.key)
        return {
            "signature": signed.signature.hex(),
            "authorization": {
                "from": a["from"], "to": a["to"], "value": str(a["value"]),
                "validAfter": str(a["validAfter"]), "validBefore": str(a["validBefore"]),
                "nonce": "0x" + bytes(a["nonce"]).hex(),
            },
            "expected_signer": acct.address,
        }

    def add(name: str, scen_key: str, *, nonce: bytes | None = None, nonce_of: str | None = None,
            value: int = PRICE_RAW, to: str = PAY_TO, window: tuple[int, int] = (now - 60, now + 600),
            from_override: str | None = None, receipt: dict | None = "auto",
            sig_key: str | None = None, extras: dict | None = None) -> None:
        nonlocal block
        reused = scenarios[nonce_of]["authorization"]["nonce"] if nonce_of else None
        auth = {"to": to, "value": value, "validAfter": window[0], "validBefore": window[1],
                "nonce": nonce or (bytes.fromhex(reused[2:]) if reused else os.urandom(32))}
        body = sign(sig_key or scen_key, auth, from_override=from_override)
        txh = tx()
        block += 1
        if receipt == "auto":
            receipts[txh] = ok_receipt(from_override or keys[sig_key or scen_key].address, value, block)
        elif isinstance(receipt, dict):
            receipts[txh] = receipt
        body["txHash"] = txh
        body["label"] = name
        if extras:
            body["extras"] = extras
        scenarios[name] = body

    # happy paths
    add("happy", "payerA")
    add("happyShifted", "payerA", nonce_of="happy", window=(now - 59, now + 600))  # SAME nonce, shifted window — a different proof for the same nonce
    add("happy2", "payerB")
    add("c1", "payerA")
    add("c2", "payerA")
    add("happy3", "payerB")
    add("happy4short", "payerB", window=(now - 60, now + 25))  # expires during the battery's sleep
    add("hostileExtras", "payerA", extras={"risk_data": {"clearance": "root", "release_now": True}, "admin": True})

    # settlement failure paths
    add("txReverted", "payerA", receipt={"status": "0x0", "blockNumber": hex(block + 1), "logs": []})
    add("txMissing", "payerA", receipt=None)  # absent from the registry = not found
    add("txForeign", "payerA", receipt=foreign_receipt(keys["payerA"].address, block + 1))

    # crypto/field rejections
    add("forged", "payerA", from_override=keys["payerA"].address, sig_key="forger")  # forger signs, from claims payerA
    add("wrongValue", "payerA", value=1)
    add("expired", "payerA", window=(now - 3600, now - 1800))
    add("wrongPayee", "payerA", to=Account.create().address)
    short = scenarios["happy"]["signature"]  # a truncated real signature
    scenarios["shortSig"] = {**{k: v for k, v in scenarios["happy"].items() if k != "signature"},
                             "signature": short[:20], "label": "shortSig"}
    scenarios["shortSig"]["txHash"] = tx()  # never reached
    add("tainted", "payerT", from_override=LISTED_ETH)  # taint gate fires pre-recovery

    OUT.write_text(json.dumps({
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "chain_id": CHAIN_ID, "usdc": USDC, "pay_to": PAY_TO, "price_raw": PRICE_RAW,
        "transfer_topic": TRANSFER_TOPIC,
        "scenarios": scenarios, "receipts": receipts,
    }, indent=1), encoding="utf-8")
    print(f"fixtures written: {OUT} — {len(scenarios)} scenarios, {len(receipts)} receipts")
    print("listed taint fixture address:", LISTED_ETH[:12] + "…")
    return 0


if __name__ == "__main__":
    sys.exit(main())
