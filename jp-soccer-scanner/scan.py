#!/usr/bin/env python3
"""
jp-soccer malware scanner
─────────────────────────
Scans a target repository for jp-soccer campaign malware signatures,
identifies C1 servers, and writes a JSON summary.

Usage:
  ./scan.py <target_path>
  ./scan.py <target_path> --output /path/to/results/

Campaign IOCs detected:
  • .vscode/tasks.json  runOn:folderOpen auto-execution
  • curl | node         direct payload pipe in tasks
  • npm lifecycle hooks that start background servers
  • new Function('require', ...) remote code execution
  • { ...process.env } environment variable exfiltration
  • AUTH_API base64-encoded C1 URL
  • isMatch = true authentication bypass
  • BSC blockchain contract getMemo() C2 pattern
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

# Allow running from any directory
sys.path.insert(0, str(Path(__file__).parent))

from lib.signatures import SIGNATURES, SEVERITY_SCORE, KNOWN_B64_BONUS
from lib.reporter import new_summary, save, print_scan_results

def get_git_remote_url(path: Path) -> str | None:
    """Return the 'origin' remote URL for the git repo at path, or None."""
    try:
        result = subprocess.run(
            ["git", "-C", str(path), "remote", "get-url", "origin"],
            capture_output=True, text=True, timeout=5,
        )
        url = result.stdout.strip()
        return url if result.returncode == 0 and url else None
    except (OSError, subprocess.TimeoutExpired):
        return None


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


def extract_c1_servers(findings: list[dict]) -> list[dict]:
    """Pull C1 server entries out of finding evidence fields."""
    c1_map: dict[str, dict] = {}

    for f in findings:
        # Direct URL from TASKS_C1_DOMAIN or ENV_KNOWN_B64
        url = f.get("c1_url")
        if url and url not in c1_map:
            token_match = re.search(r"[?&]token=([^&\s]+)", url)
            c1_map[url] = {
                "url": url,
                "source": f["file"],
                "method": "curl|node" if f["id"] == "TASKS_C1_DOMAIN" else "AUTH_API/atob",
                "token": token_match.group(1) if token_match else None,
            }

        # Extract URL from evidence text for ENV_KNOWN_B64
        if f["id"] == "ENV_KNOWN_B64":
            m = re.search(r"→\s*(https?://\S+)", f["evidence"])
            if m:
                url = m.group(1).rstrip("\"'")
                if url not in c1_map:
                    c1_map[url] = {
                        "url": url,
                        "source": f["file"],
                        "method": "AUTH_API/atob",
                        "token": None,
                    }

    return list(c1_map.values())


def score_confidence(findings: list[dict]) -> int:
    score = 0
    for f in findings:
        score += SEVERITY_SCORE.get(f["severity"], 0)
        if f["id"] == "ENV_KNOWN_B64":
            score += KNOWN_B64_BONUS
    return min(score, 100)


def verdict_from_score(score: int, findings: list[dict]) -> str:
    critical_count = sum(1 for f in findings if f["severity"] == "CRITICAL")
    if score >= 50 or critical_count >= 2:
        return "INFECTED"
    if score >= 20 or critical_count >= 1:
        return "SUSPICIOUS"
    return "CLEAN"


def build_summary_text(summary: dict) -> str:
    v = summary["verdict"]
    n = len(summary["findings"])
    c1s = summary["c1_servers"]
    c1_str = ", ".join(c["url"] for c in c1s) if c1s else "none identified"
    critical = sum(1 for f in summary["findings"] if f["severity"] == "CRITICAL")
    high = sum(1 for f in summary["findings"] if f["severity"] == "HIGH")
    return (
        f"{v} — {n} signatures matched ({critical} CRITICAL, {high} HIGH). "
        f"Confidence: {summary['confidence']}%. "
        f"C1: {c1_str}."
    )


def scan(target_path: Path) -> dict:
    summary = new_summary(str(target_path), git_repo_url=get_git_remote_url(target_path))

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
                # Bubble up c1_url for extraction
                if "c1_url" in hit:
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

    summary["findings"]   = deduped
    summary["confidence"] = score_confidence(deduped)
    summary["verdict"]    = verdict_from_score(summary["confidence"], deduped)
    summary["c1_servers"] = extract_c1_servers(deduped)
    summary["summary_text"] = build_summary_text(summary)

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Scan a repository for jp-soccer campaign malware signatures.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("target_path", help="Path to the repository to scan")
    parser.add_argument(
        "--output", default=None,
        help="Directory to write the JSON summary (default: ./results/)",
    )
    args = parser.parse_args()

    target = Path(args.target_path).expanduser().resolve()
    output_dir = Path(args.output).expanduser().resolve() if args.output else (
        Path(__file__).parent / "results"
    )

    print(f"Scanning {target} …")
    summary = scan(target)
    print_scan_results(summary)

    out_path = save(summary, output_dir)
    print(f"Summary written to: {out_path}\n")


if __name__ == "__main__":
    main()
