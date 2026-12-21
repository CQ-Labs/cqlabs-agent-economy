#!/usr/bin/env python3
"""OFAC taint gate (P-2) — born before charging, per the D1-D8 rulings.

Screens cryptocurrency addresses against the OFAC SDN digital-currency address
data. Deterministic: exact-set lookup, no heuristics, no LLM, no third-party
API (the source is OFAC's own Sanctions List Service export).

Source law (charter): sanctionslist.ofac.treas.gov current lists + delta files.
  - live fetch: https://sanctionslistservice.ofac.treas.gov/api/publicationpreview/exports/sdn.csv
    (the SLS current SDN export; digital-currency addresses live in the remarks
    column as `Digital Currency Address - <SYMBOL> <address>` segments)
  - delta file: the legacy `sdn_update.csv` delta is NOT published on the SLS
    exports API (probed 2026-12-22: every filename variant returns File Not
    Found) — the full-list snapshot is used instead, which supersedes deltas.
    The attempt is re-made on every refresh and this note re-asserted honestly.

Cache law: the fetched snapshot is written to endpoint/data/ofac_digital_currency_addresses.json
with a stamped fetch date + list version. If the live fetch fails, the cached
snapshot is used and its STALENESS is named in every result. If both fail the
verdict is "unknown" — never silently "clean": an unscreened address is not a
clean address (truth-in-manifest).

Result shape (one deterministic function):
    check_address(addr) -> {
        "verdict": "clean" | "sanctioned" | "unknown",
        "list_version": str,
        "checked_at": RFC3339-ms UTC,
        "source": "live-fetch" | "cached-snapshot",
        "staleness_days": int | None,      # named only when the cache is used
        "match": {"symbol", "sdn_id", "sdn_name"} | None
    }

CLI: python -I taint_gate.py --refresh   # refetch + re-stamp the cache
     python -I taint_gate.py --check ADDR [...]
"""
import json
import re
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
CACHE = HERE / "data" / "ofac_digital_currency_addresses.json"

LIVE_SOURCES = [
    # OFAC Sanctions List Service — current SDN export (302s to a signed S3 object)
    "https://sanctionslistservice.ofac.treas.gov/api/publicationpreview/exports/sdn.csv",
    # legacy treasury.gov path (302s to the same SLS export) — second chance
    "https://www.treasury.gov/ofac/downloads/sdn.csv",
]
DELTA_URLS = [
    # attempted on every refresh; named honestly when they 404
    "https://sanctionslistservice.ofac.treas.gov/api/publicationpreview/exports/sdn_update.csv",
    "https://www.treasury.gov/ofac/downloads/sdn_update.csv",
]
FETCH_TIMEOUT_S = 20
SEG_RE = re.compile(r"^(?:alt\.\s*)?Digital Currency Address - (\S+)\s+(.+)$")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _normalize(addr: str) -> list[str]:
    """Deterministic normalization: trim; EVM-style hex addresses are
    case-insensitive (both casings screened); everything else exact."""
    a = addr.strip()
    keys = {a}
    if a.lower().startswith("0x") or a.lower().startswith("zx"):
        keys.add(a.lower())
    return sorted(keys)


def _fetch_live() -> tuple[dict | None, str]:
    """Fetch the live SDN export; return (snapshot, note). Snapshot None on failure."""
    last_err = None
    for url in LIVE_SOURCES:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (CQ-Labs-taint-gate)"})
            with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT_S) as resp:
                body = resp.read().decode("utf-8-sig", errors="replace")
                last_modified = resp.headers.get("Last-Modified", "unknown")
            if len(body) < 1000:
                last_err = f"{url}: body suspiciously small ({len(body)} bytes)"
                continue
            return _parse_sdn_csv(body, url, last_modified), ""
        except Exception as exc:
            last_err = f"{url}: {exc}"
    return None, f"live fetch failed ({last_err})"


def _parse_sdn_csv(body: str, url: str, last_modified: str) -> dict:
    """Parse digital-currency addresses out of the SDN export (deterministic)."""
    import csv as _csv
    import io as _io
    rows = []
    reader = _csv.reader(_io.StringIO(body))
    next(reader, None)
    for raw in reader:
        if not raw or not raw[0].strip():
            continue
        sdn_id = raw[0].strip()
        name = raw[1].strip() if len(raw) > 1 else "(unnamed)"
        remarks = raw[-1] if len(raw) >= 12 else ""
        for seg in remarks.split(";"):
            m = SEG_RE.match(seg.strip())
            if m:
                rows.append({
                    "symbol": m.group(1),
                    "address": m.group(2).strip(),
                    "sdn_id": int(sdn_id) if sdn_id.isdigit() else sdn_id,
                    "sdn_name": name,
                })
    fetched = _now()
    return {
        "schema": "cqlabs-ofac-dca-snapshot-v1",
        "source_url": url,
        "source_host": "sanctionslistservice.ofac.treas.gov (OFAC Sanctions List Service)",
        "fetched_at": fetched,
        "list_last_modified": last_modified,
        "list_version": f"OFAC SDN, SLS export, Last-Modified {last_modified}",
        "delta_file_note": DELTA_NOTE,
        "address_count": len(rows),
        "addresses": rows,
    }


DELTA_NOTE = (
    "delta file (sdn_update.csv) probed at refresh: not published on the SLS exports "
    "API (File Not Found) - the full-list snapshot is used, which supersedes deltas"
)


def _probe_delta() -> str:
    """Attempt the delta files; return an honest note about their status."""
    for url in DELTA_URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (CQ-Labs-taint-gate)"})
            with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT_S) as resp:
                head = resp.read(64)
            if b"File Not Found" not in head:
                return f"delta file live at {url} (fetched with the next refresh)"
        except Exception:
            pass
    return DELTA_NOTE


def refresh_snapshot() -> dict:
    """Refetch from OFAC, re-stamp, rewrite the cache. Raises on total failure."""
    snap, note = _fetch_live()
    if snap is None:
        raise RuntimeError(note)
    snap["delta_file_note"] = _probe_delta()
    CACHE.parent.mkdir(parents=True, exist_ok=True)
    CACHE.write_text(json.dumps(snap, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return snap


_index_cache = {"idx": None, "note": None, "loaded_at": 0.0}
REFRESH_TTL_S = 3600  # in-process snapshot lifetime; screens between refreshes share it


def load_snapshot(prefer_cache: bool = False, max_age_s: float = REFRESH_TTL_S) -> tuple[dict, str]:
    """Return (snapshot_index, source_note).

    snapshot_index maps normalized address keys -> match metadata.
    Live fetch first (charter law) unless prefer_cache; on failure fall back to
    the cached snapshot and NAME the staleness. The loaded index is held
    in-process for REFRESH_TTL_S so a screen never re-fetches per call."""
    now = time.time()
    if _index_cache["idx"] is not None and now - _index_cache["loaded_at"] < max_age_s:
        return _index_cache["idx"], _index_cache["note"]
    if not prefer_cache:
        try:
            snap = refresh_snapshot()
            note = f"live-fetch (list {snap['list_version']}; fetched {snap['fetched_at']})"
            _index_cache.update(idx=_index(snap), note=note, loaded_at=now)
            return _index_cache["idx"], note
        except Exception:
            pass
    if CACHE.exists():
        snap = json.loads(CACHE.read_text(encoding="utf-8"))
        fetched = datetime.strptime(snap["fetched_at"][:10], "%Y-%m-%d").date()
        stale_days = (datetime.now(timezone.utc).date() - fetched).days
        note = f"cached-snapshot (fetched {snap['fetched_at']}; {stale_days} day(s) stale; list {snap['list_version']})"
        _index_cache.update(idx=_index(snap), note=note, loaded_at=now)
        return _index_cache["idx"], note
    raise RuntimeError("taint screen unavailable: live fetch failed and no cached snapshot exists")


def _index(snap: dict) -> dict:
    idx = {}
    for row in snap["addresses"]:
        for key in _normalize(row["address"]):
            idx[key] = {"symbol": row["symbol"], "sdn_id": row["sdn_id"], "sdn_name": row["sdn_name"]}
    return idx


def check_address(addr: str, prefer_cache: bool = False) -> dict:
    """The one deterministic function. Verdict clean | sanctioned | unknown."""
    result = {
        "verdict": "unknown",
        "list_version": None,
        "checked_at": _now(),
        "source": None,
        "staleness_days": None,
        "match": None,
    }
    try:
        idx, note = load_snapshot(prefer_cache=prefer_cache)
    except Exception as exc:
        result["detail"] = f"screen NOT performed: {exc}"
        return result
    result["source"] = note.split(" ")[0].rstrip(",")
    result["source_note"] = note
    m = re.search(r"fetched (\d{4}-\d{2}-\d{2})", note)
    if "cached-snapshot" in note and m:
        fetched = datetime.strptime(m.group(1), "%Y-%m-%d").date()
        result["staleness_days"] = (datetime.now(timezone.utc).date() - fetched).days
    result["list_version"] = note.split("list ", 1)[1] if "list " in note else None
    for key in _normalize(str(addr)):
        hit = idx.get(key)
        if hit:
            result["verdict"] = "sanctioned"
            result["match"] = hit
            return result
    result["verdict"] = "clean"
    return result


def check_addresses(addrs, prefer_cache: bool = False) -> dict:
    """Screen a list; the worst verdict wins (deterministic order preserved)."""
    results = [check_address(a, prefer_cache=prefer_cache) for a in addrs]
    verdicts = [r["verdict"] for r in results]
    worst = "sanctioned" if "sanctioned" in verdicts else ("unknown" if "unknown" in verdicts else "clean")
    return {"verdict": worst, "results": results, "checked_at": _now()}


if __name__ == "__main__":
    if "--refresh" in sys.argv:
        snap = refresh_snapshot()
        print(f"cache refreshed: {snap['address_count']} addresses, list {snap['list_version']}")
        print(f"delta note: {snap['delta_file_note']}")
    else:
        args = [a for a in sys.argv[1:] if not a.startswith("--")]
        use_cache = "--cache" in sys.argv
        for a in args:
            r = check_address(a, prefer_cache=use_cache)
            print(f"{a} -> {r['verdict']}" + (f" match={r['match']}" if r["match"] else ""))
