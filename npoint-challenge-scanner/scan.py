#!/usr/bin/env python3
"""
npoint-challenge-scanner malware scanner
────────────────────────────────────────
Scans a target repository for npoint-challenge campaign malware signatures,
identifies C1 servers, and writes a JSON summary.

Usage:
  ./scan.py <target_path>
  ./scan.py <target_path> --output /path/to/results/
"""

import argparse
import sys
from pathlib import Path

# Allow running from any directory
sys.path.insert(0, str(Path(__file__).parent))

from lib.signatures import SIGNATURES
from lib.reporter import new_summary, save, print_scan_results

# Directories that are never scanned
SKIP_DIRS = {
    "node_modules", ".git", ".next", "dist", "build",
    "__pycache__", ".cache", "coverage", ".nyc_output",
}

def collect_files(root: Path, globs: list[str]) -> list[Path]:
    """Return all files under root matching any of the given glob patterns,
    skipping irrelevant directories."""
    found = set()
    for pattern in globs:
        if "**" in pattern or "/" in pattern:
            for p in root.glob(pattern):
                if p.is_file() and not any(s in p.parts for s in SKIP_DIRS):
                    found.add(p)
        else:
            # Flat match: search every subdirectory
            for p in root.rglob(pattern):
                if p.is_file() and not any(s in p.parts for s in SKIP_DIRS):
                    found.add(p)
    return sorted(found)

def determine_family(hits: list[dict]) -> list[str]:
    """Determine which malware family based on signature hits."""
    sigs = {h["id"] for h in hits}

    has_npoint = "ENV_DB_API_KEY" in sigs or "JS_GET_COOKIE" in sigs or "JS_SECRET_HEADER" in sigs or "ENV_KNOWN_NPOINT_B64" in sigs
    has_jp_soccer = "ENV_AUTH_API" in sigs or "JS_IP_CHECK_HEADER" in sigs or "JS_SPREAD_ENV" in sigs
    has_blockchain = "JS_BLOCKCHAIN_RCE" in sigs
    has_common = "JS_NEW_FUNCTION_REQUIRE" in sigs or "JS_AUTH_BYPASS" in sigs or "PKG_MALICIOUS_HOOK" in sigs

    families = []
    if has_npoint:
        families.append("npoint-challenge")
    if has_jp_soccer:
        families.append("jp-soccer")
    if has_blockchain:
        families.append("bet-poker")
    if has_common and not families:
        families.append("unknown-contagious-interview")

    return families if families else ["clean"]

def scan(target_path: Path) -> dict:
    summary = new_summary(str(target_path))

    if not target_path.is_dir():
        print(f"[ERROR] Target path is not a directory: {target_path}", file=sys.stderr)
        sys.exit(1)

    all_findings: list[dict] = []
    scanned_files = set()

    for sig in SIGNATURES:
        files = collect_files(target_path, sig["file_globs"])
        for fpath in files:
            scanned_files.add(str(fpath))
            try:
                content = fpath.read_text(errors="replace")
            except OSError:
                continue

            hits = sig["check"](fpath, content)
            for hit in hits:
                finding = {
                    "id":          hit.get("id_override", sig["id"]),
                    "severity":    hit.get("severity_override", sig["severity"]),
                    "description": hit.get("description_override", sig["description"]),
                    "file":        str(fpath.relative_to(target_path)),
                    "line":        hit.get("line"),
                    "evidence":    hit.get("evidence", ""),
                }
                
                # Bubble up c1_url for extraction if applicable
                if "c1_url" in hit and hit["c1_url"]:
                    finding["c1_url"] = hit["c1_url"]
                    
                all_findings.append(finding)

    # De-duplicate (same id + file + evidence)
    seen = set()
    deduped = []
    for f in all_findings:
        key = (f["id"], f["file"], f["evidence"])
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    # Build summary
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
    sig_counts = {}
    for hit in deduped:
        sev = hit["severity"]
        sig_id = hit["id"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        sig_counts[sig_id] = sig_counts.get(sig_id, 0) + 1

    summary["summary"]["files_scanned"] = len(scanned_files)
    summary["summary"]["total_hits"] = len(deduped)
    summary["summary"]["severity_counts"] = severity_counts
    summary["summary"]["signature_counts"] = sig_counts

    # Calculate confidence
    critical_count = severity_counts.get("CRITICAL", 0)
    high_count = severity_counts.get("HIGH", 0)
    if critical_count >= 3:
        confidence = "HIGH"
        confidence_pct = min(95, 50 + critical_count * 10 + high_count * 5)
    elif critical_count >= 1:
        confidence = "MEDIUM"
        confidence_pct = min(80, 30 + critical_count * 15 + high_count * 5)
    elif high_count >= 2:
        confidence = "LOW"
        confidence_pct = min(50, 10 + high_count * 10)
    else:
        confidence = "NONE"
        confidence_pct = 0

    summary["verdict"]["confidence"] = confidence
    summary["verdict"]["confidence_pct"] = confidence_pct
    summary["verdict"]["is_malicious"] = critical_count >= 2
    summary["verdict"]["family"] = determine_family(deduped)
    
    summary["findings"] = deduped
    return summary

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Scan a repository for npoint-challenge malware signatures.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("target_path", help="Path to the repository to scan")
    parser.add_argument(
        "--output", "-o", default=None,
        help="Directory to write the JSON summary (default: ./results/)",
    )
    # Maintaining these args to not break anything using the scanner previously, although not entirely necessary
    parser.add_argument("--json", action="store_true", help="Output raw JSON only")
    parser.add_argument("--verbose", "-v", action="store_true", help="Show matches as they're found")

    args = parser.parse_args()

    target = Path(args.target_path).expanduser().resolve()
    output_dir = Path(args.output).expanduser().resolve() if args.output else (
        Path(__file__).parent / "results"
    )

    if not args.json:
        print(f"Scanning {target} …")
        
    summary = scan(target)
    
    if args.json:
        import json
        print(json.dumps(summary, indent=2))
    else:
        print_scan_results(summary)
        out_path = save(summary, output_dir)
        print(f"Summary written to: {out_path}\n")

if __name__ == "__main__":
    main()