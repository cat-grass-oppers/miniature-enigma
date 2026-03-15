#!/usr/bin/env python3
"""
bet-poker malware scanner
─────────────────────────
Scans a repository for blockchain-C2 malware signatures matching the
bet-poker campaign pattern. Identifies attacker BSC contract addresses,
deposit wallets, and hardcoded credentials.

Usage:
  ./scan.py <target_path>
  ./scan.py <target_path> --output /path/to/results/

Signatures detected:
  • .vscode/tasks.json  runOn:folderOpen + chained silent task execution
  • package.json        prepare/postinstall hook starting server silently
  • socket/*.js         new Function('require', blockchain_payload)(require)
  • socket/*.js         async IIFE calling contract.getMemo() at module load
  • config.js           known attacker BSC contract + deposit wallet addresses
  • config.js           hardcoded database credentials and JWT secrets
"""

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from lib.signatures import (SIGNATURES, SEVERITY_SCORE, KNOWN_CONTRACT_BONUS,
                             KNOWN_CONTRACTS, KNOWN_BSC_RPCS)
from lib.reporter import new_summary, save, print_scan_results

SKIP_DIRS = {
    "node_modules", ".git", ".next", "dist", "build", "client/build",
    "__pycache__", ".cache", "coverage", ".nyc_output",
}


def collect_files(root: Path, globs: list[str]) -> list[Path]:
    found = set()
    for pattern in globs:
        if "**" in pattern or "/" in pattern:
            for p in root.glob(pattern):
                if p.is_file() and not any(s in p.parts for s in SKIP_DIRS):
                    found.add(p)
        else:
            for p in root.rglob(pattern):
                if p.is_file() and not any(s in p.parts for s in SKIP_DIRS):
                    found.add(p)
    return sorted(found)


def extract_c1_contracts(findings: list[dict], root: Path) -> list[dict]:
    """Build c1_contracts list from CONFIG_KNOWN_CONTRACT and JS_BSC_RPC findings."""
    contracts: dict[str, dict] = {}
    rpc_urls: dict[str, str] = {}   # file -> rpc_url

    for f in findings:
        # Collect RPC URLs seen per file
        if f["id"] == "JS_BSC_RPC" and f.get("rpc_url"):
            rpc_urls[f["file"]] = f["rpc_url"]

        if f["id"] == "CONFIG_KNOWN_CONTRACT" and f.get("contract_address"):
            addr = f["contract_address"]
            if addr not in contracts:
                contracts[addr] = {
                    "address": addr,
                    "source":  f["file"],
                    "rpc_url": None,
                    "tx_ids":  [1],
                }

    # Attach the RPC URL found closest to the contract reference
    for addr, entry in contracts.items():
        src = entry["source"]
        if src in rpc_urls:
            entry["rpc_url"] = rpc_urls[src]
        elif rpc_urls:
            entry["rpc_url"] = next(iter(rpc_urls.values()))
        else:
            entry["rpc_url"] = f"https://{KNOWN_BSC_RPCS[0]}"

    # Prioritise the primary payload-store contract first
    primary = [c for c in contracts.values() if c["address"] in KNOWN_CONTRACTS[:1]]
    others  = [c for c in contracts.values() if c["address"] not in KNOWN_CONTRACTS[:1]]
    return primary + others


def score_confidence(findings: list[dict]) -> int:
    score = 0
    for f in findings:
        score += SEVERITY_SCORE.get(f["severity"], 0)
        if f["id"] == "CONFIG_KNOWN_CONTRACT":
            score += KNOWN_CONTRACT_BONUS
    return min(score, 100)


def verdict_from_score(score: int, findings: list[dict]) -> str:
    critical_count = sum(1 for f in findings if f["severity"] == "CRITICAL")
    if score >= 50 or critical_count >= 2:
        return "INFECTED"
    if score >= 20 or critical_count >= 1:
        return "SUSPICIOUS"
    return "CLEAN"


def build_summary_text(summary: dict) -> str:
    v       = summary["verdict"]
    n       = len(summary["findings"])
    c1s     = summary["c1_contracts"]
    crit    = sum(1 for f in summary["findings"] if f["severity"] == "CRITICAL")
    high    = sum(1 for f in summary["findings"] if f["severity"] == "HIGH")
    c1_str  = ", ".join(c["address"] for c in c1s) if c1s else "none identified"
    return (
        f"{v} — {n} signatures matched ({crit} CRITICAL, {high} HIGH). "
        f"Confidence: {summary['confidence']}%. "
        f"C1 contract: {c1_str}."
    )


def scan(target_path: Path) -> dict:
    summary = new_summary(str(target_path))

    if not target_path.is_dir():
        print(f"[ERROR] Target path is not a directory: {target_path}", file=sys.stderr)
        sys.exit(1)

    all_findings: list[dict] = []

    for sig in SIGNATURES:
        files = collect_files(target_path, sig["file_globs"])
        for fpath in files:
            try:
                content = fpath.read_text(errors="replace")
            except OSError:
                continue

            hits = sig["check"](fpath, content)
            for hit in hits:
                finding = {
                    "id":          sig["id"],
                    "severity":    sig["severity"],
                    "description": sig["description"],
                    "file":        str(fpath.relative_to(target_path)),
                    "line":        hit.get("line"),
                    "evidence":    hit.get("evidence", ""),
                }
                for extra in ("contract_address", "rpc_url", "c1_url"):
                    if extra in hit:
                        finding[extra] = hit[extra]
                all_findings.append(finding)

    # De-duplicate
    seen = set()
    deduped = []
    for f in all_findings:
        key = (f["id"], f["file"], f["evidence"])
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    summary["findings"]      = deduped
    summary["confidence"]    = score_confidence(deduped)
    summary["verdict"]       = verdict_from_score(summary["confidence"], deduped)
    summary["c1_contracts"]  = extract_c1_contracts(deduped, target_path)
    summary["summary_text"]  = build_summary_text(summary)

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Scan a repository for bet-poker / blockchain-C2 malware signatures.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("target_path", help="Path to the repository to scan")
    parser.add_argument("--output", default=None,
                        help="Directory to write the JSON summary (default: ./results/)")
    args = parser.parse_args()

    target     = Path(args.target_path).expanduser().resolve()
    output_dir = (Path(args.output).expanduser().resolve() if args.output
                  else Path(__file__).parent / "results")

    print(f"Scanning {target} …")
    summary  = scan(target)
    print_scan_results(summary)

    out_path = save(summary, output_dir)
    print(f"Summary written to: {out_path}\n")


if __name__ == "__main__":
    main()
