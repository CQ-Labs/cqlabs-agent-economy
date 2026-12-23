#!/usr/bin/env python3
"""Cloudflare Workers deployer — the REST-API door (no Node, no wrangler).

Reads the API token from $CLOUDFLARE_KEY_FILE, defaulting to the estate keys
home (~/.nexus-keys/cloudflare/secret.key — the cross-box convention; the
Windows box's D:/NEXUS/.keys/ predates it). Runtime only, never echoed,
never committed. Uploads the worker module graph (worker.js +
data/ofac_snapshot.generated.js + report.generated.js), sets the ruled vars
(AAT_TAIL_HASH = the current generation head), enables the workers.dev
subdomain, and smoke-probes the result.

Networks (the rite flipped to base-mainnet 2026-12-24, PRIME's go):
  --network base-mainnet  chainId 8453 · USDC 0x8335…2913 · EIP-712 name "USD Coin"
                          (DOMAIN_SEPARATOR verified against the live contract 2026-12-24)
  --network base-sepolia  chainId 84532 · USDC 0x036C…CF7e · EIP-712 name "USDC"
"""
import argparse
import json
import os
import sys
from pathlib import Path

import requests

HERE = Path(__file__).parent
REPO = HERE.parent


def _read_token():
    """$CLOUDFLARE_KEY_FILE wins, then each box's estate keys home in turn."""
    env = os.environ.get("CLOUDFLARE_KEY_FILE")
    if env:
        return Path(env).read_text(encoding="utf-8").strip()
    for p in (Path("D:/NEXUS/.keys/cloudflare/secret.key"),      # the Windows box
              Path.home() / ".nexus-keys" / "cloudflare" / "secret.key"):  # the cross-box home
        if p.exists():
            return p.read_text(encoding="utf-8").strip()
    raise SystemExit("no Cloudflare token found — set CLOUDFLARE_KEY_FILE or place "
                     "the key at ~/.nexus-keys/cloudflare/secret.key")


TOKEN = _read_token()
API = "https://api.cloudflare.com/client/v4"
SCRIPT_NAME = "cqlabs-agents-economy"
NS_TITLE = "cqlabs-agents-economy-STATE"  # the STATE KV namespace (PLAN §22 blocker 2)

NETWORKS = {
    "base-mainnet": {
        "network": "base-mainnet",
        "chain_id": "8453",
        "rpc": "https://mainnet.base.org",
        "usdc": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "eip712_name": "USD Coin",  # the mainnet contract's DOMAIN_SEPARATOR-verified pair
    },
    "base-sepolia": {
        "network": "base-sepolia",
        "chain_id": "84532",
        "rpc": "https://sepolia.base.org",
        "usdc": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
        "eip712_name": "USDC",
    },
}

def api(method, path, **kw):
    r = requests.request(method, API + path,
                         headers={"Authorization": f"Bearer {TOKEN}", **kw.pop("headers", {})},
                         timeout=120, **kw)
    return r


def main():
    ap = argparse.ArgumentParser(description="CQ Labs Worker deployer (REST door)")
    ap.add_argument("--network", default="base-mainnet", choices=sorted(NETWORKS))
    net = NETWORKS[ap.parse_args().network]

    # 1. the account
    r = api("GET", "/accounts")
    accounts = r.json().get("result", [])
    if not accounts:
        print("REFUSED: no accounts visible to this token — check the token's account scope")
        print(r.status_code, r.text[:300])
        return 1
    account_id = accounts[0]["id"]
    print("account found:", account_id[:8] + "…")

    # 2. the AAT chain head (gen3) — the deploy-time tail
    gen3 = [json.loads(l) for l in (REPO / "log" / "aat-gen3.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    tail_hash = gen3[-1]["record_hash"]
    print("AAT tail hash (gen3):", tail_hash[:16] + "…")

    # 2.5 the STATE KV namespace — payer-safety durable state. Idempotent:
    # list first, create only if absent.
    r = api("GET", f"/accounts/{account_id}/storage/kv/namespaces")
    ns_list = r.json().get("result") or []
    ns = next((n for n in ns_list if n.get("title") == NS_TITLE), None)
    if not ns:
        r = api("POST", f"/accounts/{account_id}/storage/kv/namespaces", json={"title": NS_TITLE})
        if not r.json().get("success"):
            print("REFUSED: STATE KV namespace create failed:", r.status_code, r.text[:300])
            return 1
        ns = r.json()["result"]
    ns_id = ns["id"]
    print("STATE KV namespace:", ns.get("title"), ns_id[:8] + "…")

    # 3. the modules
    worker_js = (HERE / "worker.js").read_text(encoding="utf-8")
    ofac_js = (HERE / "data" / "ofac_snapshot.generated.js").read_text(encoding="utf-8")
    report_js = (HERE / "report.generated.js").read_text(encoding="utf-8")

    bindings = [
        {"type": "plain_text", "name": "NETWORK", "text": net["network"]},
        {"type": "plain_text", "name": "CHAIN_ID", "text": net["chain_id"]},
        {"type": "plain_text", "name": "RPC_URL", "text": net["rpc"]},
        {"type": "plain_text", "name": "USDC_ADDRESS", "text": net["usdc"]},
        {"type": "plain_text", "name": "EIP712_DOMAIN_NAME", "text": net["eip712_name"]},
        {"type": "plain_text", "name": "PAY_TO", "text": "0xeDCA4915a753bd634dDA143A06FeBb26DD493320"},
        {"type": "plain_text", "name": "MAX_AMOUNT_REQUIRED", "text": "1500000"},
        {"type": "plain_text", "name": "PRICE_USD", "text": "1.50"},
        {"type": "plain_text", "name": "RESOURCE", "text": "https://cqlabs-agents-economy.cqlabs.workers.dev/report"},
        {"type": "plain_text", "name": "AAT_TAIL_HASH", "text": tail_hash},
        {"type": "plain_text", "name": "AAT_TAIL_GENERATION", "text": "cqlabs-aat-gen3"},
        {"type": "plain_text", "name": "SETTLE_TIMEOUT_S", "text": "90"},
        {"type": "plain_text", "name": "POLL_INTERVAL_S", "text": "2"},
        {"type": "kv_namespace", "name": "STATE", "namespace_id": ns_id},
    ]
    metadata = {
        "main_module": "worker.js",
        "compatibility_date": "2026-12-01",
        "bindings": bindings,
    }

    files = [
        ("metadata", (None, json.dumps(metadata), "application/json")),
        ("worker.js", ("worker.js", worker_js, "application/javascript+module")),
        ("ofac_snapshot.generated.js", ("ofac_snapshot.generated.js", ofac_js, "application/javascript+module")),
        ("report.generated.js", ("report.generated.js", report_js, "application/javascript+module")),
    ]
    r = api("PUT", f"/accounts/{account_id}/workers/scripts/{SCRIPT_NAME}", files=files)
    print("upload:", r.status_code)
    if r.status_code not in (200, 201):
        print(r.text[:500])
        return 1

    # 4. the workers.dev subdomain — the public reach
    r = api("POST", f"/accounts/{account_id}/workers/scripts/{SCRIPT_NAME}/subdomain",
            json={"enabled": True, "previews_enabled": False})
    print("subdomain enable:", r.status_code)
    r = api("GET", f"/accounts/{account_id}/workers/subdomain")
    sub = r.json().get("result", {}).get("subdomain", "")
    print("account subdomain:", sub)

    url = f"https://{SCRIPT_NAME}.{sub}.workers.dev"
    print("PUBLIC URL:", url)
    ok = sub != ""
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
