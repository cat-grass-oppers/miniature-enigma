"""
Summary JSON helpers — read, write, and pretty-print scan and infra-discovery results.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

_RED    = "\033[91m"
_YELLOW = "\033[93m"
_GREEN  = "\033[92m"
_CYAN   = "\033[96m"
_BOLD   = "\033[1m"
_RESET  = "\033[0m"

SEVERITY_COLOUR = {"CRITICAL": _RED + _BOLD, "HIGH": _YELLOW, "MEDIUM": _CYAN}
VERDICT_COLOUR  = {"INFECTED": _RED + _BOLD, "SUSPICIOUS": _YELLOW + _BOLD, "CLEAN": _GREEN + _BOLD}


def new_summary(target_path: str) -> dict:
    return {
        "tool": "bet-poker-scanner v1.0",
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "target_path": str(Path(target_path).resolve()),
        "verdict": "CLEAN",
        "confidence": 0,
        "c1_contracts": [],
        "findings": [],
        "summary_text": "",
    }


def save(summary: dict, output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    out_path = output_dir / f"scan-{ts}.json"
    out_path.write_text(json.dumps(summary, indent=2))
    return out_path


def load(path: Path) -> dict:
    return json.loads(path.read_text())


def update_and_save(summary: dict, path: Path) -> None:
    path.write_text(json.dumps(summary, indent=2))


def print_scan_results(summary: dict) -> None:
    verdict  = summary["verdict"]
    conf     = summary["confidence"]
    findings = summary["findings"]
    c1s      = summary["c1_contracts"]

    vc = VERDICT_COLOUR.get(verdict, "")
    print(f"\n{_BOLD}{'─'*62}{_RESET}")
    print(f"  Target  : {summary['target_path']}")
    print(f"  Verdict : {vc}{verdict}{_RESET}  (confidence {conf}%)")
    print(f"{'─'*62}{_RESET}")

    if not findings:
        print(f"  {_GREEN}No malware signatures detected.{_RESET}\n")
        return

    for sev in ("CRITICAL", "HIGH", "MEDIUM"):
        group = [f for f in findings if f["severity"] == sev]
        if not group:
            continue
        sc = SEVERITY_COLOUR.get(sev, "")
        print(f"\n  {sc}[{sev}]{_RESET}")
        for f in group:
            loc = f["file"]
            if f.get("line"):
                loc += f":{f['line']}"
            print(f"    {_BOLD}{f['id']}{_RESET}  {loc}")
            print(f"      {f['description']}")
            print(f"      {_CYAN}↳ {f['evidence']}{_RESET}")

    if c1s:
        print(f"\n  {_BOLD}Blockchain C1 contracts identified:{_RESET}")
        for c1 in c1s:
            print(f"    {_RED}{c1['address']}{_RESET}  [{c1['source']}]")
            if c1.get("rpc_url"):
                print(f"      RPC: {c1['rpc_url']}")
            if c1.get("tx_ids"):
                print(f"      tx_ids queried: {c1['tx_ids']}")

    print()


def print_infra_results(summary: dict) -> None:
    disc = summary.get("infra_discovery")
    if not disc:
        print(f"\n{_YELLOW}No infrastructure discovery data in summary.{_RESET}\n")
        return

    print(f"\n{_BOLD}{'─'*62}{_RESET}")
    print(f"  Infrastructure Discovery — {disc['discovery_time']}")
    print(f"{'─'*62}{_RESET}")

    # Blockchain payloads
    for bp in disc.get("blockchain_payloads", []):
        js_flag = f"{_GREEN}looks like JS{_RESET}" if bp.get("looks_like_js") else f"{_YELLOW}not JS{_RESET}"
        err = bp.get("error")
        if err:
            print(f"\n  {_RED}[BLOCKCHAIN] {bp['contract']} tx={bp['tx_id']} — ERROR: {err}{_RESET}")
        else:
            print(f"\n  {_BOLD}[BLOCKCHAIN] {bp['contract']} tx={bp['tx_id']}{_RESET}")
            print(f"  Payload: {bp.get('payload_length', 0)} bytes  {js_flag}")
            if bp.get("payload_preview"):
                print(f"  Preview: {_CYAN}{bp['payload_preview'][:80]}…{_RESET}")

    # C2 servers extracted from payload
    for c2 in disc.get("c2_servers", []):
        print(f"\n  {_BOLD}C2: {c2['base_url']}{_RESET}  (from: {c2['extracted_from']})")
        print(f"  {'Method':<6} {'Endpoint':<30} {'Status':<8} {'Latency':<10} Preview")
        print(f"  {'─'*76}")
        for endpoint, result in c2.get("endpoints", {}).items():
            st   = result.get("status", "ERR")
            lat  = f"{result.get('latency_ms', '?')} ms"
            prev = (result.get("body_preview") or "")[:35]
            method = result.get("method", "GET")
            sc2 = _GREEN if isinstance(st, int) and st < 400 else _YELLOW
            print(f"  {method:<6} {endpoint:<30} {sc2}{str(st):<8}{_RESET} {lat:<10} {prev}")

    # BSCScan attribution
    bsc = disc.get("bscscan", {})
    if bsc:
        print(f"\n  {_BOLD}BSCScan Attribution:{_RESET}")

        pc = bsc.get("payload_contract", {})
        if pc.get("deployer"):
            print(f"  Payload contract deployer : {_RED}{pc['deployer']}{_RESET}")
            if pc.get("creation_tx"):
                print(f"  Creation tx               : {pc['creation_tx']}")
            if pc.get("creation_date"):
                print(f"  Deployed                  : {pc['creation_date']}")
            if pc.get("other_contracts_by_deployer"):
                print(f"  Other deployer contracts  : {len(pc['other_contracts_by_deployer'])}")
                for addr in pc["other_contracts_by_deployer"][:5]:
                    print(f"    {addr}")
        elif pc.get("error"):
            print(f"  Payload contract          : {_YELLOW}{pc['error']}{_RESET}")

        dw = bsc.get("deposit_wallet", {})
        if dw.get("balance_bnb") is not None:
            print(f"  Deposit wallet balance    : {_YELLOW}{dw['balance_bnb']} BNB{_RESET}")
        if dw.get("total_tx_count"):
            print(f"  Deposit wallet tx count   : {dw['total_tx_count']}")
        if dw.get("recent_senders"):
            print(f"  Recent deposit senders    :")
            for tx in dw["recent_senders"][:5]:
                print(f"    {tx.get('from','?')}  {tx.get('value_bnb','?')} BNB  {tx.get('timeStamp','')}")

    print()
