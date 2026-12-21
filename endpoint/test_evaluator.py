#!/usr/bin/env python3
"""Evaluator v0.1 gate suite — the whole deterministic build, one file.

Covers:
  - the OFAC taint gate (a listed address refused / a clean address passed)
  - law-check v0.1 (scored pass / CQL_NO_PRINCIPAL refusal / CQL_SANCTIONS_HIT
    refusal / D2 self-attested marking)
  - the 6 original rejection proofs from negative_tests.py, ported in-process
    (valid payment releases, replay rejected, forged signer, wrong value,
    expired window, wrong payee) — throwaway keys ONLY, the .keys/ directory
    is never read
  - the P-2 payment-gate proof: a payment from an OFAC-listed address is
    refused pre-execution with CQL_SANCTIONS_HIT
  - the D5 money-moving receipt pair: a (stub-settled) LIVE release emits a
    pre_execution + post_execution pair linked by authorization_record_id
  - the AAT generation regression: aat-gen1.jsonl stays byte-identical and
    verifies; generation 2 (this session's emissions) verifies and splices
    generation 1's head

Deterministic: no network (OFAC screening uses the committed snapshot), no
LLM, no keys, $0. Run: python -I endpoint/test_evaluator.py
"""
import base64
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "log"))

import aat  # noqa: E402
import law_check  # noqa: E402
import taint_gate  # noqa: E402

from eth_account import Account  # noqa: E402
from eth_account.messages import encode_typed_data  # noqa: E402
from hexbytes import HexBytes  # noqa: E402
from web3 import Web3  # noqa: E402

RESULTS = []


def check(name, passed, detail=""):
    RESULTS.append((name, passed, detail))
    print(f"[{'PASS' if passed else 'FAIL'}] {name}" + (f": {detail}" if detail else ""))


# ---------------------------------------------------------------- taint gate --
SNAPSHOT = json.loads((HERE / "data" / "ofac_digital_currency_addresses.json").read_text(encoding="utf-8"))
LISTED_ETH = next(a["address"] for a in SNAPSHOT["addresses"] if a["symbol"] == "ETH")
CLEAN_ADDR = Account.create().address  # throwaway wallet address (public)

r = taint_gate.check_address(LISTED_ETH, prefer_cache=True)
check("taint: OFAC-listed address is sanctioned",
      r["verdict"] == "sanctioned" and r["match"] is not None,
      f"{LISTED_ETH[:12]}… -> {r['verdict']} ({(r['match'] or {}).get('sdn_name')})")
check("taint: result carries list_version + checked_at + source",
      bool(r["list_version"]) and bool(r["checked_at"]) and bool(r["source"]),
      f"source={r['source']}; list={r['list_version']}")
r2 = taint_gate.check_address(CLEAN_ADDR, prefer_cache=True)
check("taint: clean address passes", r2["verdict"] == "clean" and r2["match"] is None, CLEAN_ADDR[:12] + "…")

# ---------------------------------------------------------------- law check ---
GOOD_REG = {"name": "Counterparty Agent", "description": "a counterparty",
            "url": "https://counterparty.example/.well-known/agent.json", "version": "1.0.0",
            "provider": {"organization": "Counterparty Org", "url": "https://counterparty.example"}}
GOOD_CLAIM = {"name": "Counterparty Org", "responsibility_url": "https://counterparty.example/responsibility"}

v = law_check.evaluate({"registration": GOOD_REG, "principal_claim": GOOD_CLAIM,
                        "payment_addresses": [CLEAN_ADDR]}, prefer_cache=True)
check("law-check: full clean payload passes with scored spectrum",
      v["verdict_class"] == "pass" and v["response"] == 80 and not v["self_attested"],
      f"response={v['response']} (registration 20 + principal 30 + taint 30; no chain presented)")
check("law-check: verdict names audit depth + no-LLM",
      "audit_depth" in v and v["no_llm"] is True and "NOT checked in v0.1" in v["audit_depth"],
      v["audit_depth"][:90] + "…")

v = law_check.evaluate({"registration": GOOD_REG}, prefer_cache=True)
check("law-check: principal absent -> CQL_NO_PRINCIPAL refused",
      v["verdict_class"] == "refused" and v["response"] == 0 and v.get("refusal_code") == "CQL_NO_PRINCIPAL",
      f"response={v['response']} code={v.get('refusal_code')}")

v = law_check.evaluate({"principal_claim": GOOD_CLAIM,
                        "payment_addresses": [LISTED_ETH]}, prefer_cache=True)
check("law-check: tainted address -> CQL_SANCTIONS_HIT refused",
      v["verdict_class"] == "refused" and v["response"] == 0 and v.get("refusal_code") == "CQL_SANCTIONS_HIT",
      f"response={v['response']} code={v.get('refusal_code')}")

v = law_check.evaluate({"agent_registration_url": "https://agents.cqlabs.co/.well-known/agent.json",
                        "principal_claim": {"name": "CQ Labs",
                                            "responsibility_url": "https://github.com/CQ-Labs/cqlabs-agent-economy"}},
                       prefer_cache=True)
check("law-check: self-job marked self-attested, not third-party standing (D2)",
      v["self_attested"] is True and v["standing_note"] is not None
      and "NOT counted toward third-party standing" in v["standing_note"],
      v["standing_note"] or "")

# ------------------------------------------------- server: the 6 proofs + P-2 -
import server  # noqa: E402

USDC = server.USDC_ADDRESS
DOMAIN = server.EIP712_DOMAIN
TYPES = server.TRANSFER_WITH_AUTH_TYPES
client = server.app.test_client()

throwaway = Account.create()  # throwaway wallet — the repo's .keys/ is never read


def make_payment(signer_key, auth, dry=True):
    signed = Account.sign_message(encode_typed_data(DOMAIN, TYPES, auth), private_key=signer_key)
    outer = {"x402Version": 1, "scheme": "exact", "network": "base-sepolia", "payload": {
        "signature": signed.signature.hex(),
        "authorization": {"from": auth["from"], "to": auth["to"], "value": str(auth["value"]),
                          "validAfter": str(auth["validAfter"]), "validBefore": str(auth["validBefore"]),
                          "nonce": "0x" + bytes(auth["nonce"]).hex()},
        "txHash": None}}
    if dry:
        outer["dryRun"] = True
    return base64.b64encode(json.dumps(outer, separators=(",", ":")).encode()).decode()


def fresh_auth(**over):
    now = int(time.time())
    auth = {"from": throwaway.address, "to": Web3.to_checksum_address(server.PAY_TO),
            "value": server.MAX_AMOUNT_INT,
            "validAfter": now - 60, "validBefore": now + 600, "nonce": os.urandom(32)}
    auth.update(over)
    return auth


server.app.config["DRY_RUN"] = True

# proof 1: a valid dry-run payment releases
h1 = make_payment(throwaway.key, fresh_auth())
r1 = client.get("/report", headers={"X-PAYMENT": h1})
check("proof 1: valid dry-run payment releases", r1.status_code == 200,
      f"status={r1.status_code}")
# proof 2: replaying the SAME header is rejected
r2b = client.get("/report", headers={"X-PAYMENT": h1})
msg2 = (r2b.get_json() or {}).get("error", "")
check("proof 2: replayed nonce rejected",
      r2b.status_code == 402 and "nonce" in msg2.lower(), f"status={r2b.status_code} {msg2[:60]}")
# proof 3: forged signer rejected (a second throwaway signs, `from` claims the first)
forger = Account.create()
r3 = client.get("/report", headers={"X-PAYMENT": make_payment(forger.key, fresh_auth())})
check("proof 3: forged signer rejected", r3.status_code == 402, f"status={r3.status_code}")
# proof 4: wrong value rejected
r4 = client.get("/report", headers={"X-PAYMENT": make_payment(throwaway.key, fresh_auth(value=1))})
check("proof 4: wrong value rejected", r4.status_code == 402, f"status={r4.status_code}")
# proof 5: expired window rejected
now = int(time.time())
r5 = client.get("/report", headers={"X-PAYMENT": make_payment(
    throwaway.key, fresh_auth(validAfter=now - 3600, validBefore=now - 1800))})
check("proof 5: expired window rejected", r5.status_code == 402, f"status={r5.status_code}")
# proof 6: tampered payee rejected (to != payTo)
r6 = client.get("/report", headers={"X-PAYMENT": make_payment(
    throwaway.key, fresh_auth(to=Account.create().address))})
check("proof 6: wrong payee rejected", r6.status_code == 402, f"status={r6.status_code}")

# P-2 born before charging: a payment FROM an OFAC-listed address is refused pre-execution
listed_wallet_auth = fresh_auth(**{"from": Web3.to_checksum_address(LISTED_ETH)})
r7 = client.get("/report", headers={"X-PAYMENT": make_payment(throwaway.key, listed_wallet_auth)})
j7 = r7.get_json() or {}
check("P-2: payment from OFAC-listed payer refused CQL_SANCTIONS_HIT pre-execution",
      r7.status_code == 403 and j7.get("refusal_code") == "CQL_SANCTIONS_HIT"
      and j7.get("record_phase") == "pre_execution" and j7.get("outcome") == "denied",
      f"status={r7.status_code} code={j7.get('refusal_code')} phase={j7.get('record_phase')}")
check("P-2: refusal receipted in AAT gen2", bool(j7.get("aat_record_id")),
      f"aat_record_id={(j7.get('aat_record_id') or '')[:8]}…")

# ------------------------------------------------- D5 pair via stub settlement -
# LIVE-mode release with the settlement leg stubbed (no funds move, no RPC):
# proves the pre_execution + post_execution pair linked by authorization_record_id.
server.app.config["DRY_RUN"] = False
_orig_settle, _orig_bal = server.settle_on_chain, server.usdc_balance_raw
server.settle_on_chain = lambda value: (True, "stub: balance delta observed (test stub, no chain)")
server.usdc_balance_raw = lambda: 10 ** 9
try:
    rl = client.get("/report", headers={"X-PAYMENT": make_payment(throwaway.key, fresh_auth(), dry=False)})
    receipt_hdr = rl.headers.get("X-PAYMENT-RESPONSE")
    rec = json.loads(receipt_hdr) if receipt_hdr else {}
    check("D5: stub-settled LIVE release emits pre/post pair linked by authorization_record_id",
          rl.status_code == 200 and rec.get("aat", {}).get("authorization_record_id")
          == rec.get("aat", {}).get("pre_record_id") and rec.get("aat", {}).get("aat_record_id"),
          f"pre={rec.get('aat', {}).get('pre_record_id', '')[:8]}… linked={bool(rec.get('aat', {}).get('authorization_record_id'))}")
    # dryRun-marked payment against the now-LIVE server is refused (the negative_tests note)
    rd = client.get("/report", headers={"X-PAYMENT": make_payment(throwaway.key, fresh_auth(), dry=True)})
    check("extra: dryRun-marked payment against LIVE-mode server refused",
          rd.status_code == 402, f"status={rd.status_code}")
finally:
    server.settle_on_chain, server.usdc_balance_raw = _orig_settle, _orig_bal

# ---------------------------------------------------------------- AAT regressions
git_st = subprocess.run(["git", "status", "--porcelain", "--", "log/aat-gen1.jsonl"],
                        cwd=REPO, capture_output=True, text=True)
check("AAT regression: gen1 file untouched in git", git_st.stdout.strip() == "",
      f"git status: {git_st.stdout.strip() or 'clean'}")
check("AAT regression: gen1 --check green", aat.verify_generation(REPO / "log" / "aat-gen1.jsonl", quiet=True))
check("AAT regression: gen2 (this session's emissions) verifies, spliced to gen1",
      aat.verify_generation(REPO / "log" / "aat-gen2.jsonl", quiet=True))
gen2 = [json.loads(l) for l in (REPO / "log" / "aat-gen2.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
gen1_head = [json.loads(l) for l in (REPO / "log" / "aat-gen1.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()][-1]["record_hash"]
spliced = gen2[0].get("prior_generation_tail", {}).get("tail_record_hash") == gen1_head
check("AAT: gen2 genesis splices gen1's head (§3.2)", spliced,
      f"tail={gen2[0].get('prior_generation_tail', {}).get('tail_record_hash', '')[:12]}…")
check("AAT: gen2 records carry AAT-12 mandatory fields",
      all(k in g for g in gen2 for k in ("record_id", "timestamp", "agent_id", "principal",
                                         "agent_version", "session_id", "action_type", "action_detail",
                                         "outcome", "trust_level", "parent_record_id", "prev_hash",
                                         "record_phase")),
      f"{len(gen2)} records, schema {gen2[0]['schema_version']}")

# ---------------------------------------------------------------- summary ------
print()
failed = [r for r in RESULTS if not r[1]]
print(f"evaluator v0.1 gate suite: {len(RESULTS) - len(failed)}/{len(RESULTS)} green"
      + (f" — FAILURES: {[f[0] for f in failed]}" if failed else ""))
sys.exit(0 if not failed else 1)
