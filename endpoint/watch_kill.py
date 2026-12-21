#!/usr/bin/env python3
"""CQ Labs watcher - fires the self-loop kill the moment funds land.

Polls the client pay-agent wallet every 60s. When ETH >= 0.001 (gas) AND
USDC >= 1.5 (payment) are on the wallet, it ensures the endpoint server is up
and runs client.py automatically (LIVE mode) - the kill fires as soon as the
faucet hand-gate is satisfied by a human.

Modes:
  default            funding watcher (polls, then fires LIVE)
  --dry-run          no balance thresholds: health-checks the server, fires
                     client.py --dry-run immediately (unfunded proof run)
"""
import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

import requests
from web3 import Web3

DEFAULT_ADDRESSES_FILE = "D:/NEXUS/tmp/20261221-wild-test/.keys/addresses.json"
DEFAULT_SERVER = "http://127.0.0.1:5000"
DEFAULT_RPC = "https://sepolia.base.org"
DEFAULT_VENV_PY = "D:/NEXUS/tmp/20261221-wild-test/.venv/Scripts/python.exe"
ENDPOINT_DIR = Path(__file__).resolve().parent

ERC20_BAL_ABI = [{"constant": True, "inputs": [{"name": "account", "type": "address"}],
                  "name": "balanceOf", "outputs": [{"name": "", "type": "uint256"}],
                  "stateMutability": "view", "type": "function"}]


def log(msg: str) -> None:
    print(f"[watch] {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}", flush=True)


def server_up(url: str) -> bool:
    try:
        return requests.get(f"{url}/health", timeout=5).status_code == 200
    except requests.RequestException:
        return False


def start_server(venv_py: str, dry_run: bool) -> subprocess.Popen:
    cmd = [venv_py, str(ENDPOINT_DIR / "server.py")]
    if dry_run:
        cmd.append("--dry-run")
    log(f"starting server: {' '.join(cmd)}")
    return subprocess.Popen(cmd, cwd=str(ENDPOINT_DIR))


def main() -> int:
    parser = argparse.ArgumentParser(description="CQ Labs self-loop kill watcher")
    parser.add_argument("--addresses-file", default=DEFAULT_ADDRESSES_FILE)
    parser.add_argument("--server", default=DEFAULT_SERVER)
    parser.add_argument("--rpc", default=DEFAULT_RPC)
    parser.add_argument("--venv-python", default=DEFAULT_VENV_PY)
    parser.add_argument("--threshold-eth", type=float, default=0.001)
    parser.add_argument("--threshold-usdc", type=float, default=1.5)
    parser.add_argument("--interval", type=int, default=60)
    parser.add_argument("--dry-run", action="store_true",
                        help="skip funding thresholds, fire a dry-run kill immediately")
    args = parser.parse_args()

    meta = json.loads(Path(args.addresses_file).read_text(encoding="utf-8"))
    client_address = meta["client"]["address"]
    usdc_addr = Web3.to_checksum_address(meta.get("usdc", "0x036CbD53842c5426634e7929541eC2318f3dCF7e"))
    log(f"watching client wallet {client_address} (pay-agent)")
    log(f"thresholds: ETH>={args.threshold_eth} USDC>={args.threshold_usdc} interval={args.interval}s")

    if args.dry_run:
        if not server_up(args.server):
            proc = start_server(args.venv_python, dry_run=True)
            time.sleep(3)
            if not server_up(args.server):
                log("FATAL: could not start dry-run server")
                proc.terminate()
                return 2
        log("firing DRY-RUN kill")
        rc = subprocess.call([args.venv_python, str(ENDPOINT_DIR / "client.py"), "--dry-run"])
        log(f"client exited rc={rc}")
        return rc

    w3 = Web3(Web3.HTTPProvider(args.rpc, request_kwargs={"timeout": 15}))
    usdc = w3.eth.contract(address=usdc_addr, abi=ERC20_BAL_ABI)

    while True:
        try:
            eth_raw = w3.eth.get_balance(client_address)
            usdc_raw = int(usdc.functions.balanceOf(client_address).call())
        except Exception as exc:
            log(f"RPC error: {exc}")
            time.sleep(args.interval)
            continue
        eth = eth_raw / 1e18
        usdc = usdc_raw / 1e6
        log(f"client wallet: ETH={eth:.6f}  USDC={usdc:.6f}")
        if eth >= args.threshold_eth and usdc >= args.threshold_usdc:
            log("FUNDING THRESHOLDS MET - firing the self-loop kill (LIVE)")
            if not server_up(args.server):
                start_server(args.venv_python, dry_run=False)
                time.sleep(3)
            rc = subprocess.call([args.venv_python, str(ENDPOINT_DIR / "client.py")])
            log(f"client exited rc={rc}")
            log("hand-gate closed: kill executed from funding alone" if rc == 0
                else "kill fired but client reported failure - inspect above log")
            return rc
        time.sleep(args.interval)


if __name__ == "__main__":
    sys.exit(main())
