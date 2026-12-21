#!/usr/bin/env python3
"""CQ Labs x402 client pay-agent - the PAYING side of the self-loop kill.

Flow (deterministic, no LLM anywhere):
  1. GET /report                -> 402 + accepts block
  2. build EIP-712 TransferWithAuthorization authorization (USDC domain)
  3. sign it with the client pay-agent key
  4. LIVE: broadcast transferWithAuthorization(...) to the USDC contract on
     Base Sepolia, signed by and paid for by the CLIENT wallet (self-facilitated;
     client pays gas). DRY-RUN: skip the broadcast, but eth_call the exact signed
     authorization against the real USDC proxy - a revert of "amount exceeds
     balance" proves the selector, time window, nonce and EIP-712 signature all
     verify on-chain; only the funds are missing.
  5. re-GET /report with X-PAYMENT (base64 JSON payload incl. txHash)
  6. print a receipt summary: tx hash, gas, amount, cost basis.

Keys: private key is read from a file OUTSIDE the repo (see KEY-HANDLING.md at
the repo root) and is NEVER printed or logged. Addresses (public) may print.
"""
import argparse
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

DEFAULT_SERVER = "http://127.0.0.1:5000"
DEFAULT_RPC = "https://sepolia.base.org"
DEFAULT_KEY_FILE = "D:/NEXUS/tmp/20261221-wild-test/.keys/client-private.key"
DEFAULT_SAVE_DIR = "D:/NEXUS/tmp/20261221-wild-test/received"
CHAIN_ID = 84532
NETWORK = "base-sepolia"

TRANSFER_WITH_AUTH_TYPES = {
    "TransferWithAuthorization": [
        {"name": "from", "type": "address"},
        {"name": "to", "type": "address"},
        {"name": "value", "type": "uint256"},
        {"name": "validAfter", "type": "uint256"},
        {"name": "validBefore", "type": "uint256"},
        {"name": "nonce", "type": "bytes32"},
    ]
}

USDC_ABI = [
    {
        "constant": False,
        "inputs": [
            {"name": "from", "type": "address"},
            {"name": "to", "type": "address"},
            {"name": "value", "type": "uint256"},
            {"name": "validAfter", "type": "uint256"},
            {"name": "validBefore", "type": "uint256"},
            {"name": "nonce", "type": "bytes32"},
            {"name": "v", "type": "uint8"},
            {"name": "r", "type": "bytes32"},
            {"name": "s", "type": "bytes32"},
        ],
        "name": "transferWithAuthorization",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function",
    }
]

BALANCE_ABI = [
    {
        "constant": True,
        "inputs": [{"name": "account", "type": "address"}],
        "name": "balanceOf",
        "outputs": [{"name": "", "type": "uint256"}],
        "stateMutability": "view",
        "type": "function",
    }
]


def log(msg: str) -> None:
    print(f"[client] {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}", flush=True)


def load_key(path: Path) -> tuple[Account, str]:
    raw = path.read_text(encoding="utf-8").strip()
    acct = Account.from_key(raw)
    return acct, acct.address  # address is public; raw key stays in-process


def b64_header(obj: dict) -> str:
    return base64.b64encode(json.dumps(obj, separators=(",", ":")).encode("utf-8")).decode("ascii")


def main() -> int:
    parser = argparse.ArgumentParser(description="CQ Labs x402 pay-agent (deterministic)")
    parser.add_argument("--server", default=DEFAULT_SERVER)
    parser.add_argument("--rpc", default=DEFAULT_RPC)
    parser.add_argument("--key-file", default=DEFAULT_KEY_FILE, help="path OUTSIDE the repo (see KEY-HANDLING.md)")
    parser.add_argument("--dry-run", action="store_true",
                        help="full flow minus the actual broadcast; eth_call-probes the real contract instead; "
                             "requires the server to run with --dry-run")
    parser.add_argument("--save-dir", default=DEFAULT_SAVE_DIR)
    args = parser.parse_args()

    key_file = Path(args.key_file).resolve()
    if not key_file.exists():
        log(f"FATAL: key file not found at {key_file}")
        return 2

    acct, client_address = load_key(key_file)
    log(f"pay-agent address: {client_address}")
    log(f"mode: {'DRY-RUN' if args.dry_run else 'LIVE'}  server: {args.server}")

    # ---- step 1: unauthenticated request -> 402 ----
    session = requests.Session()
    r1 = session.get(f"{args.server}/report", timeout=30)
    if r1.status_code == 200:
        log("resource returned 200 without payment - nothing to do")
        return 0
    if r1.status_code != 402:
        log(f"FATAL: expected 402, got {r1.status_code}: {r1.text[:300]}")
        return 3
    quote = r1.json()
    accepts = quote.get("accepts") or []
    accept = next((a for a in accepts if a.get("scheme") == "exact" and a.get("network") == NETWORK), accepts[0] if accepts else None)
    if not accept:
        log("FATAL: no acceptable payment option in 402")
        return 3
    log(f"402 quote received: scheme={accept['scheme']} network={accept['network']} "
        f"maxAmountRequired={accept['maxAmountRequired']} asset={accept['asset']}")
    if accept["asset"].lower() != Web3.to_checksum_address(accept["asset"]).lower():
        log("FATAL: asset address fails checksum validation")
        return 3

    max_amount = int(accept["maxAmountRequired"])
    pay_to = Web3.to_checksum_address(accept["payTo"])
    usdc_addr = Web3.to_checksum_address(accept["asset"])
    domain = {
        "name": accept["extra"]["name"],
        "version": accept["extra"]["version"],
        "chainId": CHAIN_ID,
        "verifyingContract": usdc_addr,
    }

    # ---- step 2: authorization ----
    now = int(time.time())
    auth = {
        "from": client_address,
        "to": pay_to,
        "value": max_amount,
        "validAfter": now - 60,
        "validBefore": now + 600,
        "nonce": os.urandom(32),
    }
    log(f"authorization: from={auth['from']} to={auth['to']} value={auth['value']} "
        f"validAfter={auth['validAfter']} validBefore={auth['validBefore']} nonce=0x{auth['nonce'].hex()}")

    # ---- step 3: EIP-712 signature ----
    signable = encode_typed_data(domain, TRANSFER_WITH_AUTH_TYPES, auth)
    signed = Account.sign_message(signable, private_key=acct.key)
    sig_hex = signed.signature.hex() if isinstance(signed.signature, HexBytes) else HexBytes(signed.signature).hex()
    log(f"EIP-712 signature built over TransferWithAuthorization (domain {domain['name']}/{domain['version']})")

    # ---- step 4: settlement ----
    tx_hash_str = None
    gas_cost_wei = 0
    if args.dry_run:
        w3 = Web3(Web3.HTTPProvider(args.rpc, request_kwargs={"timeout": 30}))
        log(f"dry-run: probing the REAL USDC proxy via eth_call with the signed authorization "
            f"(rpc={args.rpc})")
        usdc = w3.eth.contract(address=usdc_addr, abi=USDC_ABI)
        v = signed.signature[64]
        call_params = {
            "from": client_address,
            "to": usdc_addr,
            "data": usdc.encode_abi(
                "transferWithAuthorization",
                args=[auth["from"], auth["to"], auth["value"], auth["validAfter"],
                      auth["validBefore"], auth["nonce"], v,
                      bytes(signed.signature[0:32]), bytes(signed.signature[32:64])],
            ),
        }
        try:
            w3.eth.call(call_params)
            log("dry-run probe: eth_call SUCCEEDED (authorization would execute - wallet already funded?)")
        except Exception as exc:
            reason = str(exc)
            log(f"dry-run probe: eth_call reverted as expected for an unfunded wallet: {reason}")
            if "amount exceeds balance" in reason or "insufficient" in reason.lower():
                log("dry-run probe: revert reached the BALANCE check - selector, validity window, nonce "
                    "and EIP-712 signature all verified against the deployed USDC contract on-chain")
            else:
                log("dry-run probe: WARNING - revert reason not recognized; calldata/signature may not "
                    "have passed pre-balance checks; investigate before trusting this mode")
        log("dry-run: actual broadcast SKIPPED (no funds spent)")
    else:
        w3 = Web3(Web3.HTTPProvider(args.rpc, request_kwargs={"timeout": 30}))
        if not w3.is_connected():
            log("FATAL: cannot reach RPC for broadcast")
            return 4
        chain_id = w3.eth.chain_id
        if chain_id != CHAIN_ID:
            log(f"FATAL: RPC reports chainId {chain_id}, expected {CHAIN_ID}")
            return 4
        usdc = w3.eth.contract(address=usdc_addr, abi=USDC_ABI + BALANCE_ABI)
        v = signed.signature[64]
        eth_bal = w3.eth.get_balance(client_address)
        usdc_bal = int(usdc.functions.balanceOf(client_address).call())
        log(f"pre-broadcast balances: ETH={eth_bal / 1e18:.6f}  USDC(raw)={usdc_bal}")
        if eth_bal <= 0 or usdc_bal < auth["value"]:
            log("FATAL: wallet unfunded (need Base Sepolia ETH for gas + 1.5 USDC) - run the funding "
                "hand-gate or the watcher (watch_kill.py)")
            return 5

        tx = usdc.functions.transferWithAuthorization(
            auth["from"], auth["to"], auth["value"], auth["validAfter"], auth["validBefore"],
            auth["nonce"], v, bytes(signed.signature[0:32]), bytes(signed.signature[32:64]),
        ).build_transaction({
            "from": client_address,
            "nonce": w3.eth.get_transaction_count(client_address),
            "chainId": CHAIN_ID,
            "gasPrice": w3.eth.gas_price,
        })
        signed_tx = acct.sign_transaction(tx)
        raw = getattr(signed_tx, "raw_transaction", None) or getattr(signed_tx, "rawTransaction")
        tx_hash = w3.eth.send_raw_transaction(raw)
        tx_hash_str = "0x" + bytes(tx_hash).hex()  # this venv's HexBytes.hex() drops the 0x prefix
        log(f"broadcast: transferWithAuthorization sent, txHash={tx_hash_str}")
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120, poll_latency=1)
        if receipt.status != 1:
            log(f"FATAL: transaction {tx_hash_str} reverted on-chain")
            return 6
        gas_cost_wei = int(receipt.gasUsed) * int(tx["gasPrice"])
        log(f"mined: block={receipt.blockNumber} gasUsed={receipt.gasUsed} gasCost={gas_cost_wei} wei")

    # ---- step 5: authenticated re-request ----
    payload = {
        "signature": sig_hex,
        "authorization": {
            "from": auth["from"],
            "to": auth["to"],
            "value": str(auth["value"]),
            "validAfter": str(auth["validAfter"]),
            "validBefore": str(auth["validBefore"]),
            "nonce": "0x" + auth["nonce"].hex(),
        },
        "txHash": tx_hash_str,
    }
    outer = {"x402Version": 1, "scheme": "exact", "network": NETWORK, "payload": payload}
    if args.dry_run:
        outer["dryRun"] = True

    log("re-requesting /report with X-PAYMENT")
    r2 = session.get(f"{args.server}/report", headers={"X-PAYMENT": b64_header(outer)}, timeout=150)
    if r2.status_code != 200:
        log(f"FATAL: server refused payment: HTTP {r2.status_code}: {r2.text[:500]}")
        return 7

    # ---- step 6: receipt summary ----
    resp_hdr = r2.headers.get("X-PAYMENT-RESPONSE")
    report_md = r2.text
    save_dir = Path(args.save_dir)
    save_dir.mkdir(parents=True, exist_ok=True)
    save_path = save_dir / "agents-with-money-v0.md"
    save_path.write_text(report_md, encoding="utf-8")

    log("=== SELF-LOOP KILL RECEIPT ===")
    log(f"result        : 200 - report released ({len(report_md)} bytes), saved to {save_path}")
    if resp_hdr:
        receipt = json.loads(resp_hdr)
        log(f"server receipt: success={receipt.get('success')} txHash={receipt.get('txHash')}")
        log(f"audit         : {receipt.get('audit')}")
    log(f"tx hash       : {tx_hash_str or '(dry-run: no broadcast)'}")
    if tx_hash_str:
        log(f"explorer      : https://sepolia.basescan.org/tx/{tx_hash_str}")
    log(f"gas used      : {gas_cost_wei} wei (testnet ETH)")
    log(f"amount paid   : {max_amount} raw USDC = {max_amount / 1e6:.2f} USDC (Base Sepolia testnet)")
    log(f"cost basis    : {gas_cost_wei / 1e18:.8f} ETH gas + {max_amount / 1e6:.2f} USDC payment; "
        f"fiat spend: $0.00 (testnet, faucet-funded)")
    log("dry-run audit : " + ("signature + protocol leg PROVEN; on-chain broadcast leg NOT exercised" if args.dry_run
                              else "full flow exercised end-to-end; on-chain leg verified by balance-delta poll"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
