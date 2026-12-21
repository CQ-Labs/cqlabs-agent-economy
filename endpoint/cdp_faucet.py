#!/usr/bin/env python3
"""CDP faucet requester — claims testnet funds programmatically.

Reads the CDP API key from files (never embeds secrets). Requests USDC on
Base Sepolia for the client pay-agent wallet. Prints only statuses and
public identifiers.
"""
import inspect
import json
import os
import sys
import uuid
from pathlib import Path

import requests
from cdp.auth.utils.jwt import generate_jwt, JwtOptions

KEY_DIR = Path(os.environ.get("CDP_KEY_DIR", "D:/NEXUS/.keys/cdp-api"))
HOST = "api.cdp.coinbase.com"
CLIENT_ADDR = "0xaE8D510479e58809677fFaf5390B2f2FDc4728e4"
NETWORK = "base-sepolia"


def main() -> int:
    key_id = (KEY_DIR / "key-id.txt").read_text(encoding="utf-8").strip()
    secret = (KEY_DIR / "secret.key").read_text(encoding="utf-8").strip()

    path = "/platform/v2/evm/faucet"
    jwt = generate_jwt(JwtOptions(
        api_key_id=key_id,
        api_key_secret=secret,
        request_method="POST",
        request_host=HOST,
        request_path=path,
    ))
    body = {"network": NETWORK, "token": "usdc", "address": CLIENT_ADDR}
    r = requests.post(
        f"https://{HOST}{path}",
        headers={"Authorization": f"Bearer {jwt}", "Content-Type": "application/json"},
        data=json.dumps(body),
        timeout=60,
    )
    print("status:", r.status_code)
    print("body:", r.text[:600])
    if r.status_code != 200 and r.status_code != 201:
        # one documented fallback shape: the v1 path (networkId + address only)
        path1 = "/platform/v1/faucets"
        jwt1 = generate_jwt(JwtOptions(
            api_key_id=key_id,
            api_key_secret=secret,
            request_method="POST",
            request_host=HOST,
            request_path=path1,
        ))
        r1 = requests.post(
            f"https://{HOST}{path1}",
            headers={"Authorization": f"Bearer {jwt1}", "Content-Type": "application/json"},
            data=json.dumps({"networkId": NETWORK, "address": CLIENT_ADDR}),
            timeout=60,
        )
        print("fallback status:", r1.status_code)
        print("fallback body:", r1.text[:600])
        return 0 if r1.status_code in (200, 201) else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
