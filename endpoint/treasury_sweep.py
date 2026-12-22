#!/usr/bin/env python3
"""Treasury sweep — the exposure-cap policy (custody law, 2026-12-22).

Moves collected USDC from the merchant (receive) wallet to PRIME's cold address
when the balance crosses the threshold. The merchant SIGNS the EIP-3009
authorization (the key file is read in-memory, never printed); the gas wallet
BROADCASTS and pays gas — the merchant needs no ETH.

  Dry-run first (always):
    python -I endpoint/treasury_sweep.py --to 0xYOUR_COLD_ADDRESS --network mainnet --dry-run
  Execute:
    python -I endpoint/treasury_sweep.py --to 0xYOUR_COLD_ADDRESS --network mainnet

Defaults: threshold 50 USDC (--min-usdc to change); refuses below it unless
--force. The destination is always explicit on the command line — never
hardcoded, never inferred. $0 fiat spend; testnet supported via --network
base-sepolia.
"""
import argparse
import os
import sys
import time
from pathlib import Path

from eth_account import Account
from eth_account.messages import encode_typed_data
from hexbytes import HexBytes
from web3 import Web3

HERE = Path(__file__).resolve().parent
KEYS = HERE.parent.parent / ".keys"  # the scratch .keys home — outside the repo

NETWORKS = {
    "mainnet": {
        "rpc": "https://mainnet.base.org",
        "chain_id": 8453,
        "usdc": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "gasman": "client-private.key",
    },
    "base-sepolia": {
        "rpc": "https://sepolia.base.org",
        "chain_id": 84532,
        "usdc": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
        "gasman": "client-private.key",
    },
}

USDC_ABI = [
    {"constant": True, "inputs": [{"name": "account", "type": "address"}], "name": "balanceOf",
     "outputs": [{"type": "uint256"}], "stateMutability": "view", "type": "function"},
    {"constant": False, "stateMutability": "nonpayable", "type": "function", "name": "transferWithAuthorization",
     "inputs": [{"name": "from", "type": "address"}, {"name": "to", "type": "address"},
                {"name": "value", "type": "uint256"}, {"name": "validAfter", "type": "uint256"},
                {"name": "validBefore", "type": "uint256"}, {"name": "nonce", "type": "bytes32"},
                {"name": "v", "type": "uint8"}, {"name": "r", "type": "bytes32"}, {"name": "s", "type": "bytes32"}]},
]


def log(msg):
    print(f"[sweep] {time.strftime('%H:%M:%SZ', time.gmtime())} {msg}", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Treasury sweep — cap the hot exposure (custody law)")
    ap.add_argument("--to", required=True, help="the cold destination address (explicit, never inferred)")
    ap.add_argument("--network", default="mainnet", choices=sorted(NETWORKS))
    ap.add_argument("--min-usdc", type=float, default=50.0, help="sweep only at/above this USDC balance (default 50)")
    ap.add_argument("--dry-run", action="store_true", help="quote only — nothing moves")
    ap.add_argument("--force", action="store_true", help="sweep below the threshold too (sweeps the whole balance)")
    a = ap.parse_args()

    net = NETWORKS[a.network]
    w3 = Web3(Web3.HTTPProvider(net["rpc"], request_kwargs={"timeout": 30}))
    if not w3.is_connected():
        print("FATAL: cannot reach the RPC"); return 2
    usdc = w3.eth.contract(address=Web3.to_checksum_address(net["usdc"]), abi=USDC_ABI)
    merchant = Account.from_key((KEYS / "receive-private.key").read_text(encoding="utf-8").strip())
    gasman = Account.from_key((KEYS / net["gasman"]).read_text(encoding="utf-8").strip())
    dest = Web3.to_checksum_address(a.to)
    if dest == merchant.address:
        print("FATAL: the destination IS the merchant wallet — nothing to sweep"); return 2

    balance = usdc.functions.balanceOf(merchant.address).call()
    usdc_human = balance / 1e6
    gas_eth = w3.eth.get_balance(gasman.address)
    log(f"network={a.network} merchant={merchant.address} balance={usdc_human:.2f} USDC  gasman ETH={gas_eth / 1e18:.6f}")

    if usdc_human < a.min_usdc and not a.force:
        log(f"below the ${a.min_usdc:.2f} threshold — nothing to sweep (exposure stays bounded; use --force to override)")
        return 0
    if usdc_human == 0:
        log("zero balance — nothing to sweep"); return 0
    if gas_eth == 0:
        log("FATAL: the gas wallet has no ETH for the broadcast"); return 3

    sweep_gas = w3.eth.estimate_gas({"from": gasman.address, "to": net["usdc"], "value": 0,
                                     "data": "0x"})  # placeholder; real estimate below via the build
    log(f"threshold check passed — sweeping {usdc_human:.2f} USDC -> {dest}")

    now = int(time.time())
    auth = {"from": merchant.address, "to": dest, "value": balance,
            "validAfter": now - 60, "validBefore": now + 900, "nonce": os.urandom(32)}
    signed = Account.sign_message(encode_typed_data(
        {"name": "USDC", "version": "2", "chainId": net["chain_id"], "verifyingContract": usdc.address},
        {"TransferWithAuthorization": [
            {"name": "from", "type": "address"}, {"name": "to", "type": "address"},
            {"name": "value", "type": "uint256"}, {"name": "validAfter", "type": "uint256"},
            {"name": "validBefore", "type": "uint256"}, {"name": "nonce", "type": "bytes32"}]},
        auth), private_key=merchant.key)
    v = signed.signature[64]
    tx = usdc.functions.transferWithAuthorization(
        auth["from"], auth["to"], auth["value"], auth["validAfter"], auth["validBefore"],
        auth["nonce"], v, bytes(signed.signature[0:32]), bytes(signed.signature[32:64]),
    ).build_transaction({"from": gasman.address, "nonce": w3.eth.get_transaction_count(gasman.address),
                         "maxFeePerGas": w3.to_wei(0.2, "gwei"),
                         "maxPriorityFeePerGas": w3.to_wei(0.01, "gwei"), "chainId": net["chain_id"]})
    gas_cost_eth = int(tx["gas"]) * int(tx["maxFeePerGas"]) / 1e18
    log(f"gas estimate: {tx['gas']} units ~= {gas_cost_eth:.8f} ETH paid by {gasman.address[:10]}…")

    if a.dry_run:
        log("DRY-RUN — nothing moved. Re-run without --dry-run to execute.")
        return 0

    confirm = input(f"Execute: sweep {usdc_human:.2f} USDC -> {dest}? [y/N] ")
    if not confirm.strip().lower().startswith("y"):
        log("aborted by the operator"); return 0

    signed_tx = gasman.sign_transaction(tx)
    raw = getattr(signed_tx, "raw_transaction", None) or getattr(signed_tx, "rawTransaction")
    h = w3.eth.send_raw_transaction(raw)
    tx_hash_str = "0x" + bytes(h).hex()
    rcpt = w3.eth.wait_for_transaction_receipt(h, timeout=180)
    log(f"mined: {tx_hash_str} status={rcpt.status}")
    log(f"receipt line for the ledger: treasury sweep {usdc_human:.2f} USDC -> {dest} tx {tx_hash_str}")
    if rcpt.status != 1:
        log("WARNING: the sweep tx reverted — investigate before retrying")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
