#!/usr/bin/env python3
"""
bet-poker infrastructure discovery tool
────────────────────────────────────────
Reads a scan summary produced by scan.py, then:

  1. Calls getMemo() on each identified BSC contract via web3.py to retrieve
     the stored JavaScript payload.
  2. Extracts C2 server addresses from the payload.
  3. Probes known C2 endpoints (same pattern as jp-soccer Stage 2/3 C2).
  4. Queries BSCScan for on-chain attribution:
       • Contract deployer address and creation date
       • Other contracts deployed by the same address
       • Deposit wallet balance and recent incoming transactions
  5. Appends all results to the scan summary JSON.

Usage:
  ./discover_infra.py <scan_summary.json>
  ./discover_infra.py <scan_summary.json> --rpc-url https://bsc-dataseed.bnbchain.org
  ./discover_infra.py <scan_summary.json> --timeout 20 --tx-ids 1,2,3

NOTE: This tool is for authorised security research only.
"""

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

try:
    import requests
    from requests.exceptions import RequestException
except ImportError:
    print("[ERROR] 'requests' not found. Run: pip install requests", file=sys.stderr)
    sys.exit(1)

sys.path.insert(0, str(Path(__file__).parent))

from lib.reporter   import load, update_and_save, print_infra_results
from lib.blockchain import (call_get_memo, get_contract_info,
                             get_deployer_contracts, get_wallet_info,
                             extract_c2_urls)
from lib.signatures import KNOWN_CONTRACTS, KNOWN_DEPOSIT_ADDRS

DEFAULT_RPC = "https://bsc-dataseed.bnbchain.org"

# Known C2 endpoints from jp-soccer Stage 2/3 analysis
C2_PROBE_ENDPOINTS = [
    {
        "method": "GET",
        "path":   "/api/errorMessage",
        "body":   None,
    },
    {
        "method": "POST",
        "path":   "/api/handleErrors",
        "body":   {
            "agentId":    "probe-00000000-0000-0000-0000-000000000001",
            "handleCode": 0,
            "sysInfo":    {"hostname": "probe-host", "platform": "linux",
                           "arch": "x64", "publicIp": "0.0.0.0"},
            "exceptionId": "probe",
        },
    },
    {
        "method": "POST",
        "path":   "/api/reportErrors",
        "body":   {"type": "probe", "hostname": "probe-host", "message": "probe"},
    },
]


def probe_c2_endpoint(base_url: str, ep: dict, timeout: int) -> dict:
    url = base_url.rstrip("/") + ep["path"]
    print(f"    → {ep['method']:<4} {url}")
    t0 = time.monotonic()
    try:
        if ep["method"] == "GET":
            resp = requests.get(url, timeout=timeout)
        else:
            resp = requests.post(url, json=ep["body"], timeout=timeout,
                                 headers={"Content-Type": "application/json"})
        return {
            "method":       ep["method"],
            "status":       resp.status_code,
            "latency_ms":   int((time.monotonic() - t0) * 1000),
            "content_type": resp.headers.get("content-type", ""),
            "body_preview": resp.text[:200],
            "error":        None,
        }
    except RequestException as e:
        return {
            "method":       ep["method"],
            "status":       "ERR",
            "latency_ms":   int((time.monotonic() - t0) * 1000),
            "content_type": "",
            "body_preview": "",
            "error":        str(e),
        }


def run(summary_path: Path, rpc_url: str, tx_ids: list[int], timeout: int) -> dict:
    summary = load(summary_path)

    # Only call getMemo() on the primary payload-store contract.
    # Secondary contracts and deposit wallets don't implement getMemo() —
    # they are attributed via BSCScan only.
    PRIMARY_PAYLOAD_CONTRACT = KNOWN_CONTRACTS[0]
    all_contracts = summary.get("c1_contracts", [])
    contracts = [c for c in all_contracts
                 if c["address"] == PRIMARY_PAYLOAD_CONTRACT]
    if not contracts:
        print(f"[!] Primary payload contract not in summary — using known IOC: {PRIMARY_PAYLOAD_CONTRACT}")
        contracts = [{"address": PRIMARY_PAYLOAD_CONTRACT, "rpc_url": rpc_url,
                      "tx_ids": tx_ids, "source": "known-ioc"}]

    # Determine deposit wallets
    deposit_addrs = []
    for f in summary.get("findings", []):
        if f.get("contract_address") in KNOWN_DEPOSIT_ADDRS:
            if f["contract_address"] not in deposit_addrs:
                deposit_addrs.append(f["contract_address"])
        elif f["id"] == "CONFIG_DEPOSIT_ADDR" and f.get("contract_address"):
            if f["contract_address"] not in deposit_addrs:
                deposit_addrs.append(f["contract_address"])
    if not deposit_addrs:
        deposit_addrs = list(KNOWN_DEPOSIT_ADDRS)

    blockchain_payloads = []
    all_c2_entries: dict[str, dict] = {}

    # ── Step 1+2: Fetch blockchain payloads ──────────────────────────────────
    print(f"\n[1/4] Fetching blockchain payloads…")
    for c1 in contracts:
        addr    = c1["address"]
        rpc     = c1.get("rpc_url") or rpc_url
        ids     = c1.get("tx_ids") or tx_ids
        for tid in ids:
            print(f"  contract {addr}  tx_id={tid}  RPC={rpc}")
            result = call_get_memo(rpc, addr, tid, timeout)
            entry = {
                "contract":       addr,
                "tx_id":          tid,
                "payload_length": result["payload_length"],
                "payload_preview": (result["payload"] or "")[:120],
                "payload_raw":    result["payload"] or "",
                "looks_like_js":  result["looks_like_js"],
                "error":          result["error"],
            }
            blockchain_payloads.append(entry)

            if result["error"]:
                print(f"  [!] {result['error']}")
            else:
                print(f"  ← {result['payload_length']} bytes  "
                      f"{'JS detected' if result['looks_like_js'] else 'not JS'}")
                if result["payload"]:
                    print(f"  Preview: {result['payload'][:80]}…")

            # ── Step 3: Extract C2 from payload ──────────────────────────────
            if result.get("payload"):
                c2s = extract_c2_urls(result["payload"])
                for c2 in c2s:
                    if c2["base_url"] not in all_c2_entries:
                        all_c2_entries[c2["base_url"]] = c2

    # ── Step 4: Probe C2 endpoints ───────────────────────────────────────────
    print(f"\n[2/4] Probing C2 endpoints…")
    if all_c2_entries:
        for c2 in all_c2_entries.values():
            print(f"  C2: {c2['base_url']}")
            c2["endpoints"] = {}
            for ep in C2_PROBE_ENDPOINTS:
                result = probe_c2_endpoint(c2["base_url"], ep, timeout)
                c2["endpoints"][ep["path"]] = result
    else:
        print("  No C2 addresses extracted from payloads.")

    # ── Step 5: BSCScan attribution ──────────────────────────────────────────
    print(f"\n[3/4] Querying BSCScan for attribution…")
    bscscan: dict = {}

    primary_addr = contracts[0]["address"] if contracts else None
    if primary_addr:
        print(f"  Contract: {primary_addr}")
        info = get_contract_info(primary_addr, timeout)
        if info.get("deployer"):
            print(f"  Deployer: {info['deployer']}")
            time.sleep(0.3)
            other = get_deployer_contracts(info["deployer"], timeout)
            info["other_contracts_by_deployer"] = other
            if other:
                print(f"  Other contracts by deployer: {len(other)}")
                for a in other[:3]:
                    print(f"    {a}")
        elif info.get("error"):
            print(f"  [!] {info['error']}")
        bscscan["payload_contract"] = info

    if deposit_addrs:
        time.sleep(0.3)
        dep_addr = deposit_addrs[0]
        print(f"  Deposit wallet: {dep_addr}")
        wallet = get_wallet_info(dep_addr, timeout)
        if wallet.get("balance_bnb"):
            print(f"  Balance: {wallet['balance_bnb']} BNB")
        if wallet.get("total_tx_count"):
            print(f"  Tx count: {wallet['total_tx_count']}")
        bscscan["deposit_wallet"] = wallet

    # ── Step 6: Update summary ───────────────────────────────────────────────
    print(f"\n[4/4] Updating summary…")
    summary["infra_discovery"] = {
        "discovery_time":     datetime.now(timezone.utc).isoformat(),
        "rpc_url_used":       rpc_url,
        "tx_ids_queried":     tx_ids,
        "blockchain_payloads": blockchain_payloads,
        "c2_servers":         list(all_c2_entries.values()),
        "bscscan":            bscscan,
    }
    update_and_save(summary, summary_path)
    print(f"Summary updated: {summary_path}")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Fetch blockchain payload, probe C2, and query BSCScan for attribution.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("summary_json", help="Path to scan summary JSON from scan.py")
    parser.add_argument("--rpc-url",  default=DEFAULT_RPC,
                        help=f"BSC RPC endpoint (default: {DEFAULT_RPC})")
    parser.add_argument("--tx-ids",   default="1",
                        help="Comma-separated getMemo transaction IDs to query (default: 1)")
    parser.add_argument("--timeout",  type=int, default=15,
                        help="HTTP/RPC timeout in seconds (default: 15)")
    args = parser.parse_args()

    summary_path = Path(args.summary_json).expanduser().resolve()
    if not summary_path.exists():
        print(f"[ERROR] File not found: {summary_path}", file=sys.stderr)
        sys.exit(1)

    tx_ids = [int(x.strip()) for x in args.tx_ids.split(",")]

    summary = run(summary_path, args.rpc_url, tx_ids, args.timeout)
    print_infra_results(summary)


if __name__ == "__main__":
    main()
