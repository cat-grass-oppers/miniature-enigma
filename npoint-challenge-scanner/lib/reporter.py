"""
Summary JSON helpers — read, write, and pretty-print scan results.
Adapted for npoint-challenge-scanner.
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
        "scanner": "npoint-challenge-scanner",
        "version": "1.0.0",
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "repo_path": str(Path(target_path).resolve()),
        "repo_name": Path(target_path).resolve().name,
        "git_repo_url": git_repo_url,
        "verdict": {
            "confidence": "NONE",
            "confidence_pct": 0,
            "is_malicious": False,
            "family": ["clean"]
        },
        "findings": [],
        "c1_servers": [],
        "summary": {
            "files_scanned": 0,
            "total_hits": 0,
            "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0},
            "signature_counts": {}
        }
    }


def save(summary: dict, output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    out_path = output_dir / f"scan-{ts}.json"
    out_path.write_text(json.dumps(summary, indent=2))
    return out_path

def print_scan_results(summary: dict) -> None:
    v = summary["verdict"]
    s = summary["summary"]

    print(f"\n{_BOLD}{'='*70}{_RESET}")
    print(f"  npoint-challenge-scanner v1.0.0")
    print(f"{_BOLD}{'='*70}{_RESET}")
    print(f"  Repo: {summary['repo_name']}")
    print(f"  Path: {summary['repo_path']}")
    print(f"  Time: {summary['scan_time']}")
    print(f"  Files scanned: {s['files_scanned']}")
    print(f"{_BOLD}{'='*70}{_RESET}")

    if v["is_malicious"]:
        print(f"\n  {_RED}{_BOLD}⚠️  MALICIOUS — {v['confidence']} confidence ({v['confidence_pct']}%){_RESET}")
        print(f"  Family: {', '.join(v['family'])}")
    else:
        print(f"\n  {_GREEN}{_BOLD}✅  No definitive malware detected (confidence: {v['confidence_pct']}%){_RESET}")
        if v["family"] != ["clean"]:
            print(f"  Suspicious patterns matching: {', '.join(v['family'])}")

    print(f"\n  Hits: {s['total_hits']} total")
    for sev in ["CRITICAL", "HIGH", "MEDIUM"]:
        count = s["severity_counts"].get(sev, 0)
        if count:
            icon = "🔴" if sev == "CRITICAL" else "🟡" if sev == "HIGH" else "🔵"
            print(f"    {icon} {sev}: {count}")

    if summary["findings"]:
        print(f"\n  {_BOLD}{'─'*60}{_RESET}")
        print(f"  Signature details:")
        print(f"  {_BOLD}{'─'*60}{_RESET}")
        for hit in summary["findings"]:
            sev_icon = "🔴" if hit["severity"] == "CRITICAL" else "🟡" if hit["severity"] == "HIGH" else "🔵"
            sev_col = SEVERITY_COLOUR.get(hit["severity"], "")
            print(f"    {sev_icon} [{sev_col}{hit['severity']}{_RESET}] {_BOLD}{hit['id']}{_RESET}")
            print(f"       {hit['description']}")
            print(f"       File: {hit['file']}", end="")
            if hit.get("line"):
                print(f" (line {hit['line']})", end="")
            print()
            if hit.get("evidence") and hit["evidence"] != "(file exists)":
                print(f"       Match: {_CYAN}{hit['evidence'][:100]}{_RESET}")
            print()

    print(f"{_BOLD}{'='*70}{_RESET}\n")

