#!/usr/bin/env python3
"""Treasury top-up: the merchant (receive) wallet sends USDC to the client
pay-agent via transferWithAuthorization — the merchant SIGNS the EIP-712
authorization, the CLIENT broadcasts and pays the gas. Fully internal; no
faucets."""
import sys
from pathlib import Path

from eth_account import Account
from eth_account.messages import encode_typed_data
from web3 import Web3

HERE = Path(__file__).parent
KEYS = HERE.parent.parent / ".keys"
USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
CHAIN_ID = 84532
RPC = "https://sepolia.base.org"

w3 = Web3(Web3.HTTPProvider(RPC))
merchant = Account.from_key((KEYS / "receive-private.key").read_text(encoding="utf-8").strip())
client = Account.from_key((KEYS / "client-private.key").read_text(encoding="utf-8").strip())
VALUE = 1_500_000  # 1.50 USDC

usdc = w3.eth.contract(address=USDC, abi=[
    {"name": "balanceOf", "type": "function", "stateMutability": "view",
     "inputs": [{"name": "account", "type": "address"}], "outputs": [{"type": "uint256"}]},
    {"name": "transferWithAuthorization", "type": "function", "stateMutability": "nonpayable",
     "inputs": [{"name": "from", "type": "address"}, {"name": "to", "type": "address"},
                {"name": "value", "type": "uint256"}, {"name": "validAfter", "type": "uint256"},
                {"name": "validBefore", "type": "uint256"}, {"name": "nonce", "type": "bytes32"},
                {"name": "v", "type": "uint8"}, {"name": "r", "type": "bytes32"}, {"name": "s", "type": "bytes32"}]},
])

now = w3.eth.get_block("latest").timestamp
auth = {"from": merchant.address, "to": client.address, "value": VALUE,
        "validAfter": now - 60, "validBefore": now + 600,
        "nonce": int.from_bytes(__import__("os").urandom(32), "big")}
message = encode_typed_data(
    domain_data={"name": "USDC", "version": "2", "chainId": CHAIN_ID, "verifyingContract": USDC},
    message_types={"TransferWithAuthorization": [
        {"name": "from", "type": "address"}, {"name": "to", "type": "address"},
        {"name": "value", "type": "uint256"}, {"name": "validAfter", "type": "uint256"},
        {"name": "validBefore", "type": "uint256"}, {"name": "nonce", "type": "bytes32"}]},
    message_data=auth,
)
signed = Account.sign_message(message, private_key=merchant.key)
v = signed.signature[64]
r = signed.signature[0:32]
s = signed.signature[32:64]

tx = usdc.functions.transferWithAuthorization(
    auth["from"], auth["to"], auth["value"], auth["validAfter"], auth["validBefore"],
    auth["nonce"].to_bytes(32, "big"), v, r, s,
).build_transaction({
    "from": client.address, "nonce": w3.eth.get_transaction_count(client.address),
    "gas": 100000, "maxFeePerGas": w3.to_wei(0.2, "gwei"),
    "maxPriorityFeePerGas": w3.to_wei(0.01, "gwei"), "chainId": CHAIN_ID,
})
signed_tx = client.sign_transaction(tx)
h = w3.eth.send_raw_transaction(signed_tx.raw_transaction)
rcpt = w3.eth.wait_for_transaction_receipt(h, timeout=120)
client_bal = usdc.functions.balanceOf(client.address).call()
print("top-up tx:", h.hex())
print("mined: block", rcpt["blockNumber"], "| status", rcpt["status"])
print("client USDC now:", client_bal / 1e6)
