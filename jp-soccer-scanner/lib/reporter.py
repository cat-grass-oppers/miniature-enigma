"""
Summary JSON helpers — read, write, and pretty-print scan results.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

# ANSI colours
_RED    = "\033[91m"
_YELLOW = "\033[93m"
_GREEN  = "\033[92m"
_CYAN   = "\033[96m"
_BOLD   = "\033[1m"
_RESET  = "\033[0m"

SEVERITY_COLOUR = {
    "CRITICAL": _RED + _BOLD,
    "HIGH":     _YELLOW,
    "MEDIUM":   _CYAN,
}

VERDICT_COLOUR = {
    "INFECTED":   _RED + _BOLD,
    "SUSPICIOUS": _YELLOW + _BOLD,
    "CLEAN":      _GREEN + _BOLD,
}


def new_summary(target_path: str, git_repo_url: str | None = None) -> dict:
    return {
        "tool": "jp-soccer-scanner v1.0",
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "target_path": str(Path(target_path).resolve()),
        "git_repo_url": git_repo_url,
        "verdict": "CLEAN",
        "confidence": 0,
        "c1_servers": [],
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
    c1s      = summary["c1_servers"]

    vc = VERDICT_COLOUR.get(verdict, "")
    print(f"\n{_BOLD}{'─'*60}{_RESET}")
    print(f"  Target : {summary['target_path']}")
    print(f"  Verdict: {vc}{verdict}{_RESET}  (confidence {conf}%)")
    print(f"{'─'*60}{_RESET}")

    if not findings:
        print(f"  {_GREEN}No malware signatures detected.{_RESET}\n")
        return

    # Group by severity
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
        print(f"\n  {_BOLD}C1 Servers identified:{_RESET}")
        for c1 in c1s:
            print(f"    {_RED}{c1['url']}{_RESET}  [{c1['source']}]")
            if c1.get("token"):
                print(f"      victim token: {_YELLOW}{c1['token']}{_RESET}")

    print()


def print_c2_results(summary: dict) -> None:
    disc = summary.get("c2_discovery")
    if not disc:
        print(f"\n{_YELLOW}No C2 discovery data in summary.{_RESET}\n")
        return

    print(f"\n{_BOLD}{'─'*60}{_RESET}")
    print(f"  C2 Discovery — {disc['discovery_time']}")
    print(f"{'─'*60}{_RESET}")

    c1r = disc.get("c1_response", {})
    status = c1r.get("status_code", "?")
    sc = _GREEN if status == 200 else _RED
    print(f"\n  C1 response : {sc}{status}{_RESET}  "
          f"({c1r.get('stage2_code_length', 0)} bytes"
          f"  {c1r.get('content_type', '')})")
    if c1r.get("body_preview"):
        print(f"  Preview     : {_CYAN}{c1r['body_preview'][:80]}…{_RESET}")

    for c2 in disc.get("c2_servers", []):
        print(f"\n  {_BOLD}C2: {c2['base_url']}{_RESET}  "
              f"(extracted from: {c2['extracted_from']})")
        print(f"  {'Method':<6} {'Endpoint':<30} {'Status':<8} {'Latency':<10} Preview")
        print(f"  {'─'*80}")
        for endpoint, result in c2.get("endpoints", {}).items():
            st   = result.get("status", "ERR")
            lat  = f"{result.get('latency_ms', '?')} ms"
            prev = (result.get("body_preview") or "")[:35]
            method = result.get("method", "GET")
            sc2 = _GREEN if isinstance(st, int) and st < 400 else _YELLOW
            print(f"  {method:<6} {endpoint:<30} {sc2}{str(st):<8}{_RESET} {lat:<10} {prev}")

    print()
