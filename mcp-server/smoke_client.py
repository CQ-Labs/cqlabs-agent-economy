#!/usr/bin/env python3
"""Smoke client for the CQ Labs Trust Layer MCP server (B2).

Spawns mcp_server.py as a subprocess and speaks the MCP stdio transport by
hand (newline-delimited JSON-RPC 2.0 per the MCP spec) — deliberately no MCP
client library, so this exercises the real wire format any MCP client sees.

Calls all three tools, asserts sane responses, prints results, exits non-zero
on any failure. Deterministic: no LLM, no network (the receipt-chain check is
exercised over a local file:// URL).

Usage: python smoke_client.py [--python PATH]
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SERVER = HERE / "mcp_server.py"

PROTO_VERSION = "2024-11-05"
REQUEST_TIMEOUT_S = 60

PASS_COUNT = 0
FAIL_COUNT = 0


def check(name: str, cond: bool, detail: str = ""):
    global PASS_COUNT, FAIL_COUNT
    mark = "PASS" if cond else "FAIL"
    if cond:
        PASS_COUNT += 1
    else:
        FAIL_COUNT += 1
    print(f"  [{mark}] {name}" + (f" — {detail}" if detail else ""))
    return cond


class McpProc:
    """A minimal MCP stdio client: newline-delimited JSON-RPC over pipes."""

    def __init__(self, python_exe: str):
        self.proc = subprocess.Popen(
            [python_exe, str(SERVER)],
            cwd=str(HERE),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self._next_id = 1
        self._lock = threading.Lock()

    def send(self, obj: dict):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8") + b"\n"
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def read_message(self) -> dict | None:
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError("server closed stdout (crashed?) — stderr tail: "
                               + self.proc.stderr.read(2000).decode("utf-8", "replace"))
        line = line.strip()
        if not line:
            return None
        return json.loads(line.decode("utf-8"))

    def request(self, method: str, params: dict | None) -> dict:
        """Send a request, read lines until the response with our id arrives."""
        with self._lock:
            rid = self._next_id
            self._next_id += 1
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        while True:
            msg = self.read_message()
            if msg is None:
                continue
            if msg.get("id") == rid and ("result" in msg or "error" in msg):
                return msg
            # notifications (e.g. logging) — skip

    def notify(self, method: str, params: dict | None):
        self.send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def call_tool(self, name: str, arguments: dict) -> dict:
        """tools/call and unwrap {content:[{type:text,text:<json>}], isError}."""
        resp = self.request("tools/call", {"name": name, "arguments": arguments})
        if "error" in resp:
            raise RuntimeError(f"tools/call {name} returned JSON-RPC error: {resp['error']}")
        result = resp["result"]
        if result.get("isError"):
            raise RuntimeError(f"tools/call {name} returned isError: {result}")
        text = result["content"][0]["text"]
        return json.loads(text)

    def close(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def file_url(path: Path) -> str:
    return "file:///" + str(path).replace("\\", "/")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--python", default=sys.executable, help="interpreter to run the server with")
    args = ap.parse_args()

    print(f"smoke: spawning {SERVER} with {args.python}")
    c = McpProc(args.python)

    # watchdog — never hang the harness
    def watchdog():
        import time
        time.sleep(REQUEST_TIMEOUT_S * 2)
        if c.proc.poll() is None:
            print(f"  [FAIL] watchdog: server still alive after {REQUEST_TIMEOUT_S * 2}s — killing")
            c.proc.kill()
    threading.Thread(target=watchdog, daemon=True).start()

    try:
        # ---- handshake ----
        init = c.request("initialize", {
            "protocolVersion": PROTO_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "cq-labs-smoke-client", "version": "0.1.0"},
        })
        sinfo = init.get("result", {}).get("serverInfo", {})
        print(f"  server: {sinfo.get('name')} v{sinfo.get('version')} (protocol {init.get('result', {}).get('protocolVersion')})")
        check("initialize handshake", sinfo.get("name") == "cq-labs-trust-layer", f"serverInfo.name={sinfo.get('name')!r}")
        c.notify("notifications/initialized", {})

        # ---- tools/list ----
        tl = c.request("tools/list", {})
        tools = {t["name"]: t for t in tl.get("result", {}).get("tools", [])}
        check("tools/list exposes 3 tools", set(tools) == {"verify_agent", "notarize_content", "lookup_receipts"},
              f"found={sorted(tools)}")
        check("tool descriptions carry honesty (depth-limited named)",
              all("depth" in tools[t]["description"].lower() or "v0" in tools[t]["description"].lower()
                  for t in tools))

        card_path = ROOT / ".well-known" / "agent.json"
        card = json.loads(card_path.read_text(encoding="utf-8"))
        good_addr = "0xeDCA4915a753bd634dDA143A06FeBb26DD493320"  # endpoint PAY_TO (public receive wallet)

        # ---- verify_agent: pass case (our own agent card inline) ----
        r = c.call_tool("verify_agent", {"agent_registration": card, "payment_address": good_addr})
        check("verify_agent PASS case verdict", r["verdict_class"] == "pass", f"verdict={r['verdict_class']}")
        check("verify_agent response score 0-100", isinstance(r["response"], int) and 0 <= r["response"] <= 100,
              f"response={r['response']}")
        check("verify_agent names principal", r.get("principal_of_record") == "CQ Labs",
              f"principal={r.get('principal_of_record')!r}")
        check("verify_agent audit_depth names NOT-checked list", "NOT checked" in r["audit_depth"])
        check("verify_agent checks array present", isinstance(r["checks"], list) and len(r["checks"]) >= 3)

        # ---- verify_agent: refusal (no principal of record) ----
        r = c.call_tool("verify_agent", {"agent_registration": {"name": "anonymous-agent"}, "payment_address": good_addr})
        check("verify_agent REFUSED without principal", r["verdict_class"] == "refused", f"verdict={r['verdict_class']}")
        check("verify_agent refusal scores 0", r["response"] == 0, f"response={r['response']}")
        check("verify_agent refusal names the law", any("principal" in c["detail"] for c in r["checks"]))

        # ---- verify_agent: fail (bad payment address) ----
        r = c.call_tool("verify_agent", {"agent_registration": card, "payment_address": "0x1234"})
        check("verify_agent FAIL on bad address", r["verdict_class"] == "fail", f"verdict={r['verdict_class']}")
        addr_check = next(c2 for c2 in r["checks"] if c2["check"] == "payment_address_format_valid")
        check("verify_agent fail names the address finding", addr_check["status"] == "fail", addr_check["detail"][:80])

        # ---- verify_agent: receipt-chain verification over file:// URL ----
        reg_with_chain = {
            "principal": {"principal_type": "organization", "principal_id": "Test Org", "authority_ref": "https://example.test"},
            "receipt_log": file_url(ROOT / "log" / "receipts.jsonl"),
        }
        r = c.call_tool("verify_agent", {"agent_registration": reg_with_chain, "payment_address": good_addr})
        chain_check = next((c2 for c2 in r["checks"] if c2["check"] == "receipt_chain_verified"), {})
        check("verify_agent verifies presented receipt chain", r["verdict_class"] == "pass" and chain_check.get("status") == "pass",
              f"verdict={r['verdict_class']}, chain={chain_check.get('status')}")
        legacy_entries = len([l for l in (ROOT / "log" / "receipts.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()])
        check("verify_agent chain check reports the live entry count", f"{legacy_entries} entries" in chain_check.get("detail", ""),
              chain_check.get("detail", "")[:120])

        # ---- notarize_content: valid anchor ----
        content_sha = hashlib.sha256(b"smoke-test-content for the anchor").hexdigest()
        r = c.call_tool("notarize_content", {"content_hash": content_sha, "note": "smoke test content"})
        check("notarize anchor status", r["status"] == "proof-of-existence-input", f"status={r['status']}")
        check("notarize anchors the given hash", r["anchor"]["content_hash"] == "0x" + content_sha)
        heads = r["anchor"]["chain_heads"]
        check("notarize includes verified chain heads",
              heads.get("legacy", {}).get("verified") is True and heads.get("aat_gen1", {}).get("verified") is True,
              f"legacy entries={heads.get('legacy', {}).get('entries')}, aat={heads.get('aat_gen1', {}).get('entries')}")
        check("notarize honestly names no-write", "WRITES NOTHING" in r["honesty"])
        check("notarize carries timestamp", bool(r["anchor"]["anchored_at"]), r["anchor"]["anchored_at"])

        # ---- notarize_content: invalid hash refused ----
        r = c.call_tool("notarize_content", {"content_hash": "deadbeef", "note": "bad"})
        check("notarize invalid hash -> invalid_input", r["status"] == "invalid_input" and r["errors"])

        # ---- lookup_receipts: all ----
        r = c.call_tool("lookup_receipts", {"query": "all"})
        check("lookup all returns every receipt",
              r["counts"]["legacy"] == legacy_entries and r["counts"]["aat_gen1"] == 5,
              f"legacy={r['counts']['legacy']}, aat={r['counts']['aat_gen1']}")
        cvt = r["chain_verification_at_query_time"]
        check("lookup verifies chains at query time",
              cvt.get("legacy", {}).get("verified") is True and cvt.get("aat_gen1", {}).get("verified") is True)

        # ---- lookup_receipts: by tx hash (the self-loop settlement) ----
        tx = "778a1139ba76a6d793b14bae6cebf5eb0845dc35e45f6ed6461a2f5176b20d21"
        r = c.call_tool("lookup_receipts", {"query": tx})
        raw = json.dumps(r["matches"])
        check(f"lookup by tx hash finds matches", r["total_matches"] >= 1, f"total={r['total_matches']}")
        check("lookup tx-hash matches contain the tx", tx in raw)

        # ---- lookup_receipts: by record_id (first AAT record) ----
        aat_path = ROOT / "log" / "aat-gen1.jsonl"
        first_aat = json.loads(aat_path.read_text(encoding="utf-8").splitlines()[0])
        rid = first_aat["record_id"]
        r = c.call_tool("lookup_receipts", {"query": rid})
        aat_hits = r["matches"]["aat_gen1"]
        check("lookup by record_id finds the AAT record",
              r["total_matches"] == 1 and aat_hits and aat_hits[0]["record_id"] == rid,
              f"total={r['total_matches']}")

        # ---- lookup_receipts: junk query ----
        r = c.call_tool("lookup_receipts", {"query": "zzzz-no-such-term-zzzz"})
        check("lookup junk query returns zero matches honestly", r["total_matches"] == 0)

    except Exception as exc:
        print(f"  [FAIL] exception during smoke: {exc!r}")
        global FAIL_COUNT
        FAIL_COUNT += 1
    finally:
        c.close()

    print(f"\nsmoke summary: {PASS_COUNT} passed, {FAIL_COUNT} failed")
    return 0 if FAIL_COUNT == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
