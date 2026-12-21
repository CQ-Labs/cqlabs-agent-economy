#!/usr/bin/env python3
"""CQ Labs x402 endpoint - the SOLD side of the self-loop kill, now evaluator v0.1.

Sells reports/agents-with-money-v0.md for 1.50 USDC (testnet, Base Sepolia -
ruled D1: network = Base, chainId 84532). Payment scheme: x402 "exact" - the
client pay-agent signs an EIP-712 TransferWithAuthorization over the USDC
contract, broadcasts it itself (self-facilitated, client pays gas), then
re-requests with X-PAYMENT. This server verifies the signature by EIP-712
signer recovery, checks the authorization fields, screens the payer through
the OFAC taint gate (born before charging), and verifies settlement ON-CHAIN
by polling the receive address's USDC balance delta via the public RPC (90s
window), then releases.

Evaluator v0.1 (ruled D1-D8): POST /law-check runs the deterministic gate
suite (law_check.py - registration fields, principal of record, OFAC taint,
receipt-chain linkage). NO LLM anywhere. Every response names its own audit
depth (truth-in-manifest law). Verdict receipts + payment receipts are
AAT-12-shaped (ruled D5): money-moving actions emit a pre_execution +
post_execution record pair linked by authorization_record_id, appended to
log/aat-gen2.jsonl (generation 2, spliced to generation 1's head).

Ruled D2 (self-jobs): validated but marked self-attested, never counted
toward third-party standing (see law_check.py).

Ruled D4 (bonding): the underwriter-escrow model is the ruled design for job
bonding - an underwriter posts escrow against a job's verdict, released on
the evaluator's deterministically-verifiable outcome. It is DOCUMENTED, not
built: this endpoint never holds bonded funds and the network bonding layer
(arrangement, underwriter registry, escrow contracts) is out of v0.1 scope.

Ruled D7 (merchant boundary): this endpoint sells its own digital goods and
its own judgment. It is NEVER a transfer service - it takes custody of no
third-party funds, holds no plaintext keys, and cannot be directed to move
money on anyone's behalf.
"""
import argparse
import base64
import binascii
import json
import sys
import threading
import time
from pathlib import Path

from eth_account import Account
from eth_account.messages import encode_typed_data
from flask import Flask, Response, request
from hexbytes import HexBytes
from web3 import Web3

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "log"))
import aat  # noqa: E402  (AAT-12 receipt core)
import law_check  # noqa: E402  (the deterministic evaluator)
import taint_gate  # noqa: E402  (OFAC taint gate)

# ---------------------------------------------------------------- config ----
CHAIN_ID = 84532
NETWORK = "base-sepolia"
RPC_URL = "https://sepolia.base.org"
USDC_ADDRESS = Web3.to_checksum_address("0x036CbD53842c5426634e7929541eC2318f3dCF7e")
PAY_TO = Web3.to_checksum_address("0xeDCA4915a753bd634dDA143A06FeBb26DD493320")  # receive wallet (public)
MAX_AMOUNT_REQUIRED = "1500000"  # raw units, 6 decimals = 1.50 USDC
MAX_AMOUNT_INT = 1_500_000
PRICE_USD = "1.50"
RESOURCE = "http://127.0.0.1:5000/report"
REPORT_PATH = Path(__file__).resolve().parent.parent / "reports" / "agents-with-money-v0.md"
SETTLE_TIMEOUT_S = 90
POLL_INTERVAL_S = 2

# NOTE (on-chain verified 2026-12-21): the USDC FiatToken on Base Sepolia signs
# EIP-712 with domain name "USDC" (not "USD Coin" - that is the Base MAINNET
# convention). Verified against the deployed contract: only {name:"USDC",
# version:"2"} passes the contract's own signature check; "USD Coin"/2 reverts
# "FiatTokenV2: invalid signature". Evidence: DOMAIN_SEPARATOR() on-chain equals
# keccak(abi.encode(EIP712Domain(typehash), keccak("USDC"), keccak("2"), 84532, USDC)).
EIP712_DOMAIN = {
    "name": "USDC",
    "version": "2",
    "chainId": CHAIN_ID,
    "verifyingContract": USDC_ADDRESS,
}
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

ERC20_MIN_ABI = [
    {
        "constant": True,
        "inputs": [{"name": "account", "type": "address"}],
        "name": "balanceOf",
        "outputs": [{"name": "", "type": "uint256"}],
        "stateMutability": "view",
        "type": "function",
    }
]

app = Flask(__name__)

# ---------------------------------------------------------------- state -----
_lock = threading.Lock()          # serializes the paid path (balance-delta logic)
_seen_nonces = set()              # replay protection, in-memory (v0: single process)
_w3 = None
_w3_lock = threading.Lock()
_settled_baseline = None          # USDC balance of PAY_TO at start; delta proves payment
GEN2 = REPO / "log" / "aat-gen2.jsonl"   # evaluator-v0.1 generation (splices gen1)
GEN1 = REPO / "log" / "aat-gen1.jsonl"   # the self-loop-kill generation (append-only, byte-stable)
SESSION_ID = aat.new_session_id()


def aat_log(*args, **kw) -> dict:
    """Append to generation 2, splicing generation 1's head (§3.2) when the
    file is born. Everything this endpoint does lands in the chain."""
    kw.setdefault("prior_generation_id", "cqlabs-aat-gen1-20261221")
    kw.setdefault("prior_generation_path", GEN1)
    return aat.append(GEN2, SESSION_ID, *args, **kw)
_live_audit = (
    "audit depth: EIP-712 signer recovery + authorization field checks + nonce replay set "
    "+ payer screened against OFAC SDN digital-currency snapshot + ON-CHAIN USDC "
    "balance-delta poll (>=1500000 raw, 90s window, public RPC "
    f"{RPC_URL}) - tx receipt NOT parsed, facilitator NOT used (self-facilitated)"
)
_dry_audit = (
    "audit depth: EIP-712 signer recovery + authorization field checks + nonce replay set "
    "+ payer screened against OFAC SDN digital-currency snapshot ONLY - "
    "on-chain settlement leg NOT exercised (server in dry-run mode; no balance poll)"
)


def get_w3() -> Web3:
    global _w3
    with _w3_lock:
        if _w3 is None:
            _w3 = Web3(Web3.HTTPProvider(RPC_URL, request_kwargs={"timeout": 15}))
        return _w3


def usdc_balance_raw() -> int:
    w3 = get_w3()
    c = w3.eth.contract(address=USDC_ADDRESS, abi=ERC20_MIN_ABI)
    return int(c.functions.balanceOf(PAY_TO).call())


def _json_response(status: int, body: dict, extra_headers: dict | None = None) -> Response:
    resp = Response(json.dumps(body, indent=2) + "\n", status=status, mimetype="application/json")
    for k, v in (extra_headers or {}).items():
        resp.headers[k] = v
    return resp


def payment_required(error: str) -> Response:
    body = {
        "x402Version": 1,
        "error": error,
        "accepts": [
            {
                "scheme": "exact",
                "network": NETWORK,
                "maxAmountRequired": MAX_AMOUNT_REQUIRED,
                "payTo": PAY_TO,
                "asset": USDC_ADDRESS,
                "resource": RESOURCE,
                "description": "reports/agents-with-money-v0.md - estate-authored analysis of agents with money; deterministic x402 testnet settlement",
                "mimeType": "text/markdown",
                "extra": {"name": "USDC", "version": "2"},
            }
        ],
        "audit": "402 price quote only - no verification performed on this request",
    }
    return _json_response(402, body)


def _log(msg: str) -> None:
    print(f"[server] {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}", flush=True)


def settle_on_chain(value: int) -> tuple[bool, str]:
    """Poll balanceOf(PAY_TO) until delta >= value, up to SETTLE_TIMEOUT_S."""
    global _settled_baseline
    deadline = time.time() + SETTLE_TIMEOUT_S
    target = _settled_baseline + value
    last = -1
    while time.time() < deadline:
        try:
            last = usdc_balance_raw()
        except Exception as exc:  # RPC flakiness - keep polling
            _log(f"balance poll error: {exc}")
            time.sleep(POLL_INTERVAL_S)
            continue
        if last >= target:
            _settled_baseline = last
            return True, f"balance delta observed on-chain: baseline {_settled_baseline - value} -> {last} (>= +{value})"
        time.sleep(POLL_INTERVAL_S)
    return False, f"settlement NOT observed within {SETTLE_TIMEOUT_S}s: baseline {_settled_baseline}, last observed {last}, needed >= {target}"


def handle_payment(hdr_b64: str) -> Response:
    global _settled_baseline
    # ---- decode ----
    try:
        outer = json.loads(base64.b64decode(hdr_b64, validate=True))
    except (binascii.Error, ValueError) as exc:
        return payment_required(f"X-PAYMENT header not valid base64 JSON: {exc}")

    if outer.get("scheme") != "exact" or outer.get("network") != NETWORK:
        return payment_required(f"unsupported scheme/network: scheme={outer.get('scheme')!r} network={outer.get('network')!r}")

    dry_run_client = bool(outer.get("dryRun"))
    if dry_run_client and not app.config.get("DRY_RUN", False):
        return payment_required("payment marked dryRun but this server runs in LIVE mode")

    payload = outer.get("payload") or {}
    auth = payload.get("authorization") or {}
    signature = payload.get("signature") or ""
    tx_hash = payload.get("txHash")
    for field in ("from", "to", "value", "validAfter", "validBefore", "nonce"):
        if field not in auth:
            return payment_required(f"authorization missing field: {field}")
    if not signature:
        return payment_required("payload missing signature")

    # ---- OFAC taint gate (P-2, born before charging) ----
    # the PRESENTED payer address is screened before any verification effort is
    # spent and before any funds can move; the sign-independent screen runs on
    # auth["from"] as presented.
    taint = taint_gate.check_address(str(auth["from"]))
    if taint["verdict"] == "sanctioned":
        rec = aat_log("decision",
                         {"event": "payment_refused",
                          "refusal_code": "CQL_SANCTIONS_HIT",
                          "payer_presented": str(auth["from"]),
                          "match": taint["match"],
                          "list_version": taint["list_version"],
                          "screen_source": taint["source"]},
                         "denied", record_phase="pre_execution")
        _log(f"REFUSED CQL_SANCTIONS_HIT: payer {auth['from']} on OFAC SDN "
             f"({taint['match']}); aat_record_id={rec['record_id']}")
        return _json_response(403, {
            "error": "payer address is present on the OFAC SDN digital-currency list",
            "refusal_code": "CQL_SANCTIONS_HIT",
            "outcome": "denied",
            "record_phase": "pre_execution",
            "sanctions_match": taint["match"],
            "list_version": taint["list_version"],
            "screen_source": taint["source"],
            "aat_record_id": rec["record_id"],
        })
    if taint["verdict"] == "unknown" and not dry_run_client:
        # fail-closed for the money path: charging never happens unscreened
        rec = aat_log("decision",
                         {"event": "payment_refused",
                          "refusal_code": "CQL_SANCTIONS_SCREEN_UNAVAILABLE",
                          "payer_presented": str(auth["from"]),
                          "detail": "taint screen unavailable (live fetch failed, no cached snapshot) - live payment refused"},
                         "denied", record_phase="pre_execution")
        return _json_response(503, {
            "error": "sanctions screen unavailable - live payment refused (fail-closed)",
            "refusal_code": "CQL_SANCTIONS_SCREEN_UNAVAILABLE",
            "aat_record_id": rec["record_id"],
        })

    # ---- EIP-712 signer recovery ----
    try:
        msg = {
            "from": Web3.to_checksum_address(auth["from"]),
            "to": Web3.to_checksum_address(auth["to"]),
            "value": int(auth["value"]),
            "validAfter": int(auth["validAfter"]),
            "validBefore": int(auth["validBefore"]),
            "nonce": bytes.fromhex(auth["nonce"].removeprefix("0x")),
        }
        signable = encode_typed_data(EIP712_DOMAIN, TRANSFER_WITH_AUTH_TYPES, msg)
        signer = Account.recover_message(signable, signature=HexBytes(signature))
    except Exception as exc:
        return payment_required(f"EIP-712 recovery failed: {exc}")

    now = int(time.time())
    fail = None
    if signer != msg["from"]:
        fail = f"signer {signer} != authorization.from {msg['from']}"
    elif msg["value"] != MAX_AMOUNT_INT:
        fail = f"value {msg['value']} != maxAmountRequired {MAX_AMOUNT_INT}"
    elif msg["to"] != PAY_TO:
        fail = f"authorization.to {msg['to']} != payTo {PAY_TO}"
    elif not (msg["validBefore"] > now > msg["validAfter"]):
        fail = f"validity window violated: validAfter={msg['validAfter']} validBefore={msg['validBefore']} now={now}"
    elif msg["nonce"] in _seen_nonces:
        fail = "nonce already seen (replay rejected)"
    if fail:
        _log(f"REJECT: {fail}")
        return payment_required(fail)
    _seen_nonces.add(msg["nonce"])  # consumed from the moment checks pass
    nonce_hex = "0x" + msg["nonce"].hex()

    # ---- settlement ----
    if dry_run_client:
        _log(f"DRY-RUN payment verified: signer={signer} value={msg['value']} nonce={nonce_hex} (settlement leg skipped)")
        audit = _dry_audit
        rec = aat_log("tool_response",
                         {"endpoint": "/report", "mode": "dry-run",
                          "network": NETWORK, "asset": USDC_ADDRESS,
                          "payer": signer, "amount_raw": msg["value"], "nonce": nonce_hex,
                          "sanctions_screen": {"verdict": taint["verdict"], "source": taint["source"]},
                          "audit_depth": _dry_audit},
                         "success", record_phase="concurrent")
        rec_ids = {"aat_record_id": rec["record_id"]}
    else:
        # AAT-12 money-moving law (ruled D5): pre_execution record BEFORE the act
        pre = aat_log("decision",
                         {"intent": f"release {PRICE_USD} USDC ({NETWORK}) of the report at /report to payer {signer}",
                          "rail": "x402 self-facilitated, EIP-3009 TransferWithAuthorization",
                          "payer": signer, "amount_raw": msg["value"], "nonce": nonce_hex,
                          "sanctions_screen": {"verdict": taint["verdict"], "source": taint["source"]}},
                         "success", record_phase="pre_execution")
        with _lock:
            if _settled_baseline is None:
                try:
                    _settled_baseline = usdc_balance_raw()
                    _log(f"settled baseline initialized: {PAY_TO} USDC={_settled_baseline}")
                except Exception as exc:
                    return payment_required(f"cannot reach chain for baseline: {exc}")
            ok, detail = settle_on_chain(msg["value"])
        _log(f"settlement check: {detail}")
        if not ok:
            aat_log("tool_response",
                       {"endpoint": "/report", "event": "release_aborted",
                        "detail": detail, "pre_record_id": pre["record_id"],
                        "audit_depth": _live_audit + "; settlement NOT observed - release aborted"},
                       "failure", record_phase="post_execution", authorization_record_id=pre["record_id"])
            return payment_required(detail)
        audit = _live_audit
        rec_ids = {"authorization_record_id": pre["record_id"]}

    # ---- release ----
    try:
        content = REPORT_PATH.read_text(encoding="utf-8")
    except FileNotFoundError:
        return _json_response(500, {"error": "report artifact missing on server"})
    if not dry_run_client:
        # post_execution record, linked to its pre record (ruled D5)
        post = aat_log("tool_call",
                          {"endpoint": "/report", "network": NETWORK, "asset": USDC_ADDRESS,
                           "payer": signer, "amount_raw": msg["value"], "nonce": nonce_hex,
                           "tx_hash": tx_hash,
                           "verifier": "on-chain USDC balance-delta poll (>= 1500000 raw, 90s window, public RPC)",
                           "audit_depth": audit, "released_bytes": len(content)},
                          "success", record_phase="post_execution",
                          authorization_record_id=pre["record_id"])
        rec_ids["aat_record_id"] = post["record_id"]
        rec_ids["pre_record_id"] = pre["record_id"]
    receipt = {
        "success": True,
        "network": NETWORK,
        "payer": signer,
        "payTo": PAY_TO,
        "value": str(msg["value"]),
        "nonce": nonce_hex,
        "txHash": tx_hash,
        "dryRun": dry_run_client,
        "audit": audit,
        "aat": rec_ids,
    }
    _log(f"RELEASE: {len(content)} bytes to {signer} txHash={tx_hash} dryRun={dry_run_client} aat={rec_ids}")
    resp = Response(content, status=200, mimetype="text/markdown")
    resp.headers["X-PAYMENT-RESPONSE"] = json.dumps(receipt, separators=(",", ":"))
    return resp


@app.get("/report")
def report():
    hdr = request.headers.get("X-PAYMENT")
    if not hdr:
        return payment_required("X-PAYMENT header required - accepted: exact scheme, base-sepolia, USDC (see accepts)")
    return handle_payment(hdr)


LAW_CHECK_USAGE = {
    "endpoint": "POST /law-check",
    "evaluator": law_check.EVALUATOR_VERSION,
    "no_llm": True,
    "payload": {
        "agent_registration_url": "https://... (or inline `registration` object)",
        "payment_addresses": ["0x..."],
        "principal_claim": {"name": "...", "responsibility_url": "https://..."},
        "receipt_chain_url": "https://... (optional; legacy or AAT-12 chain)",
    },
    "verdict": "ERC-8004-aligned: response 0-100 (refusal class binary, depth-checked scored), "
               "verdict_class pass|fail|refused, named checks + audit_depth",
    "query": {"cache": "?cache=1 screens against the cached OFAC snapshot (no live fetch)"},
}


@app.get("/law-check")
def law_check_help():
    return _json_response(200, LAW_CHECK_USAGE)


@app.post("/law-check")
def law_check_route():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return _json_response(400, {"error": "JSON object body required", "usage": LAW_CHECK_USAGE})
    prefer_cache = request.args.get("cache") in ("1", "true")
    verdict = law_check.evaluate(payload, prefer_cache=prefer_cache)
    refused = verdict["verdict_class"] == "refused"
    rec = aat_log("decision",
                     {"event": "law_check_verdict",
                      "verdict_class": verdict["verdict_class"],
                      "response": verdict["response"],
                      "refusal_code": verdict.get("refusal_code"),
                      "self_attested": verdict["self_attested"],
                      "evaluator_version": verdict["evaluator_version"],
                      "audit_depth": verdict["audit_depth"]},
                     "denied" if refused else "success",
                     record_phase="pre_execution" if refused else "concurrent")
    verdict["aat_record_id"] = rec["record_id"]
    _log(f"LAW-CHECK {verdict['verdict_class'].upper()} response={verdict['response']} "
         f"code={verdict.get('refusal_code')} aat_record_id={rec['record_id']}")
    return _json_response(200, verdict)


@app.get("/health")
def health():
    return _json_response(200, {
        "status": "ok",
        "chain": CHAIN_ID,
        "verifyingContract": USDC_ADDRESS,
        "payTo": PAY_TO,
        "network": NETWORK,
        "asset": USDC_ADDRESS,
        "price": PRICE_USD,
        "maxAmountRequired": MAX_AMOUNT_REQUIRED,
        "resource": RESOURCE,
        "dryRun": bool(app.config.get("DRY_RUN", False)),
        "law_check": {
            "status": "v0.1 deterministic gates (replaces the named STUB)",
            "evaluator": law_check.EVALUATOR_VERSION,
            "no_llm": True,
            "route": "POST /law-check",
            "audit": "registration-field presence + principal-of-record presence + OFAC taint screen "
                     "+ receipt-chain hash linkage; depth named per verdict in law_check.py audit_depth",
        },
        "audit": "identity/config only - no cryptographic audit performed on /health",
    })


def main() -> None:
    parser = argparse.ArgumentParser(description="CQ Labs x402 endpoint (deterministic)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    parser.add_argument("--dry-run", action="store_true",
                        help="accept dryRun-marked payments: full crypto verification, NO on-chain settlement poll")
    args = parser.parse_args()

    app.config["DRY_RUN"] = bool(args.dry_run)
    mode = "DRY-RUN" if app.config["DRY_RUN"] else "LIVE"
    _log(f"mode={mode} resource={RESOURCE} payTo={PAY_TO} asset={USDC_ADDRESS} chain={CHAIN_ID}")
    _log(f"evaluator={law_check.EVALUATOR_VERSION} aat_generation={GEN2.name} session={SESSION_ID}")
    try:
        bal = usdc_balance_raw()
        global _settled_baseline
        _settled_baseline = bal
        _log(f"settled baseline initialized: {PAY_TO} USDC={bal}")
    except Exception as exc:
        _log(f"WARNING: baseline deferred (RPC unreachable at start): {exc}")
    app.run(host=args.host, port=args.port, threaded=True)


if __name__ == "__main__":
    main()
