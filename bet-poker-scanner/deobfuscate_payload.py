#!/usr/bin/env python3
"""
bet-poker payload deobfuscator
──────────────────────────────
Deobfuscates obfuscator.io array-rotation JavaScript payloads as used by the
bet-poker blockchain-C2 campaign. The obfuscation pattern is:

  1. A string array stored in d() — all meaningful string literals are here
  2. A self-contained rotation loop that shuffles the array until a numeric
     hash of specific entries equals a known target checksum
  3. A lookup function f(index) that returns array[index - BASE]
  4. Aliases of f are used throughout the code: const n=f; const o=n; etc.

After deobfuscation the script optionally:
  --json   updates infra_discovery.c2_servers in the source scan JSON
  --report appends newly discovered C2 IOC rows to docs/report.md

Usage:
  ./deobfuscate_payload.py --json results/scan-20260313-212605.json
  ./deobfuscate_payload.py --file payload.js
  cat payload.js | ./deobfuscate_payload.py
  ./deobfuscate_payload.py --json results/scan.json --payload-index 1
  ./deobfuscate_payload.py --json results/scan.json --no-report
  ./deobfuscate_payload.py --json results/scan.json --report /path/to/report.md

NOTE: This tool is for authorised security research only.
"""

import argparse
import ast
import json
import math
import re
import sys
from datetime import date
from pathlib import Path


# ---------------------------------------------------------------------------
# JS runtime helpers
# ---------------------------------------------------------------------------

def js_parse_int(s: str) -> float:
    """Simulate JavaScript parseInt() — parse leading decimal digits only."""
    if not isinstance(s, str) or not s:
        return float("nan")
    m = re.match(r"^[+-]?\d+", s)
    return float(int(m.group())) if m else float("nan")


# ---------------------------------------------------------------------------
# Extraction helpers
# ---------------------------------------------------------------------------

def extract_string_array(js: str) -> tuple[list[str], int] | None:
    """
    Find the d() string array and the BASE offset used by the lookup function.
    Returns (array, base) or None if not found.
    """
    # Match: function d(){const s=[...];d=function(){return s;};return d();}
    m = re.search(
        r"function\s+d\s*\(\s*\)\s*\{[^{]*const\s+s\s*=\s*(\[.*?\])\s*;",
        js,
        re.DOTALL,
    )
    if not m:
        return None

    raw = m.group(1)
    # Convert JS \x## escapes inside strings to actual characters so
    # Python's ast.literal_eval can handle them
    raw = re.sub(r"\\x([0-9a-fA-F]{2})", lambda mo: chr(int(mo.group(1), 16)), raw)
    try:
        arr = ast.literal_eval(raw)
        if not isinstance(arr, list):
            return None
    except Exception as exc:
        print(f"[!] Could not parse string array: {exc}", file=sys.stderr)
        return None

    # Extract BASE from: function f(a,b){a=a-0xXX; ...}
    bm = re.search(
        r"function\s+f\s*\([^)]*\)\s*\{[^}]*a\s*=\s*a\s*-\s*(0x[0-9a-fA-F]+|\d+)\s*;",
        js,
    )
    base = int(bm.group(1), 16 if bm.group(1).startswith("0x") else 10) if bm else 0x6B
    return arr, base


def extract_rotation_target(js: str) -> int | None:
    """Extract the rotation target checksum from }(d, TARGET))."""
    m = re.search(r"\}\s*\(\s*d\s*,\s*(0x[0-9a-fA-F]+|\d+)\s*\)\s*\)", js)
    if not m:
        return None
    v = m.group(1)
    return int(v, 16) if v.startswith("0x") else int(v)


def extract_hash_formula_py(js: str, base: int) -> str | None:
    """
    Extract the rotation-check formula from the try{} block and translate it
    to a Python expression that uses:
      - a   — the current array rotation (list of strings)
      - _pi — js_parse_int()

    Returns a Python expression string, or None if not found.
    """
    m = re.search(
        r"try\s*\{\s*const\s+h\s*=\s*(.*?)\s*;\s*if\s*\(\s*h\s*===\s*c\s*\)",
        js,
        re.DOTALL,
    )
    if not m:
        return None

    formula = m.group(1)

    # Replace parseInt(m(0xXX)) → _pi(a[0xXX - BASE])
    def repl_parseInt(mo: re.Match) -> str:
        idx = int(mo.group(1), 16) - base
        return f"_pi(a[{idx}])"

    formula = re.sub(
        r"parseInt\s*\(\s*m\s*\(\s*(0x[0-9a-fA-F]+)\s*\)\s*\)",
        repl_parseInt,
        formula,
    )
    # Strip any remaining JS-specific tokens that Python can't eval
    formula = formula.replace("![]", "False")  # !![] == True in JS
    return formula


def detect_lookup_aliases(js: str) -> list[str]:
    """
    Find all single-letter (or short) aliases bound to the lookup function f.
    Handles:  const n=f;  and inside function bodies:  const o=n,  etc.
    """
    aliases: dict[str, None] = {}
    # Direct alias to f
    for mo in re.finditer(r"const\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*f\s*[;,]", js):
        aliases[mo.group(1)] = None
    # Alias chain (e.g. const o=n, where n already aliases f)
    # Two passes is enough for the campaign's nesting depth
    for _ in range(2):
        current = list(aliases)
        for name in current:
            for mo in re.finditer(
                rf"const\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*{re.escape(name)}\s*[;,]",
                js,
            ):
                aliases[mo.group(1)] = None
    # Always include the original function and common names seen in the wild
    for name in ("f", "n", "o", "m", "p", "q"):
        aliases[name] = None
    return list(aliases)


# ---------------------------------------------------------------------------
# Core deobfuscation
# ---------------------------------------------------------------------------

def find_rotation(
    arr: list[str],
    target: int,
    formula_py: str,
) -> tuple[int, list[str]] | None:
    """
    Try every rotation of arr (push/shift) until formula_py evaluates to target.
    Returns (rotation_count, rotated_array) or None.
    """
    _pi = js_parse_int  # name used inside formula_py via eval()
    a = arr.copy()
    n = len(a)

    for rot in range(n):
        try:
            h = eval(formula_py)  # noqa: S307  — controlled formula from the payload
            if not math.isnan(h) and abs(h - target) < 0.5:
                return rot, a
        except Exception:
            pass
        a.append(a.pop(0))

    return None


def build_lookup(arr: list[str], base: int) -> dict[int, str]:
    """Map hex index → resolved string."""
    return {base + i: v for i, v in enumerate(arr)}


def substitute_lookups(js: str, lookup: dict[int, str], aliases: list[str]) -> str:
    """
    Replace alias(0xHH) calls in js with the resolved string literal.
    Uses JSON-style double-quoted strings for unambiguous output.
    """
    alias_pat = "|".join(re.escape(a) for a in sorted(aliases, key=len, reverse=True))

    def repl(mo: re.Match) -> str:
        idx = int(mo.group(1), 16)
        val = lookup.get(idx)
        if val is None:
            return mo.group(0)
        # Output as a JSON string (handles escaping), strip outer quotes so
        # the result fits in the surrounding JS expression unchanged.
        return json.dumps(val)

    return re.sub(rf"(?:{alias_pat})\s*\(\s*(0x[0-9a-fA-F]+)\s*\)", repl, js)


def fold_string_concat(js: str) -> str:
    """
    Collapse adjacent string literal concatenations:
      "foo" + "bar"  →  "foobar"
      'foo' + 'bar'  →  "foobar"
    Runs repeatedly until no more folding is possible.
    """
    _dq = r'"(?:[^"\\]|\\.)*"'   # properly bounded double-quoted string
    _sq = r"'(?:[^'\\]|\\.)*'"   # properly bounded single-quoted string
    pattern = re.compile(rf"({_dq}|{_sq})\s*\+\s*({_dq}|{_sq})")

    def _fold(mo: re.Match) -> str:
        try:
            v1 = ast.literal_eval(mo.group(1))
            v2 = ast.literal_eval(mo.group(2))
            return json.dumps(v1 + v2)
        except Exception:
            return mo.group(0)  # leave unchanged on parse failure

    prev = None
    while prev != js:
        prev = js
        js = pattern.sub(_fold, js)
    return js


def strip_boilerplate(js: str) -> str:
    """
    Remove the obfuscation scaffolding:
      - the rotation IIFE:  (function(b,c){...}(d,TARGET))
      - the d() definition
      - the f() lookup function
      - const n=f; top-level alias
    """
    # Rotation IIFE — matches (function(...){...}(d, 0xNNNN));
    js = re.sub(
        r"\(function\s*\([^)]*\)\s*\{.*?\}\s*\(\s*d\s*,\s*0x[0-9a-fA-F]+\s*\)\s*\)\s*;?",
        "",
        js,
        flags=re.DOTALL,
    )
    # d() definition
    js = re.sub(
        r"function\s+d\s*\(\s*\)\s*\{.*?return\s+d\s*\(\s*\)\s*;\s*\}",
        "",
        js,
        flags=re.DOTALL,
    )
    # f() lookup function
    js = re.sub(
        r"function\s+f\s*\([^)]*\)\s*\{[^}]*\}",
        "",
        js,
    )
    # top-level alias declaration: const n=f;
    js = re.sub(r"const\s+[a-zA-Z_$]\s*=\s*f\s*;", "", js)
    return js.strip()


def deobfuscate(payload: str, verbose: bool = False) -> str:
    """
    Full pipeline: extract → rotate → substitute → strip scaffolding.
    Returns the deobfuscated JavaScript string.
    """
    # 1. Extract string array + BASE
    result = extract_string_array(payload)
    if result is None:
        print("[!] Could not locate string array — payload may use a different obfuscation scheme.", file=sys.stderr)
        return payload
    arr, base = result
    if verbose:
        print(f"[*] String array: {len(arr)} entries, BASE=0x{base:02X}", file=sys.stderr)

    # 2. Extract rotation TARGET
    target = extract_rotation_target(payload)
    if target is None:
        print("[!] Could not locate rotation target checksum.", file=sys.stderr)
        return payload
    if verbose:
        print(f"[*] Rotation target: 0x{target:X} ({target})", file=sys.stderr)

    # 3. Build hash formula in Python
    formula_py = extract_hash_formula_py(payload, base)
    if formula_py is None:
        print("[!] Could not extract hash formula — trying brute-force rotation.", file=sys.stderr)
        formula_py = "0"

    if verbose:
        print(f"[*] Hash formula (Python): {formula_py}", file=sys.stderr)

    # 4. Find the correct rotation
    rot_result = find_rotation(arr, target, formula_py)
    if rot_result is None:
        print("[!] No valid rotation found. Substituting with unrotated array.", file=sys.stderr)
        rotated = arr
        rotation = 0
    else:
        rotation, rotated = rot_result
        if verbose:
            print(f"[*] Valid rotation: {rotation}", file=sys.stderr)

    # 5. Build lookup table
    lookup = build_lookup(rotated, base)
    if verbose:
        print(f"[*] Lookup table ({len(lookup)} entries):", file=sys.stderr)
        for k, v in sorted(lookup.items()):
            print(f"    0x{k:02X} → {v!r}", file=sys.stderr)

    # 6. Detect aliases
    aliases = detect_lookup_aliases(payload)
    if verbose:
        print(f"[*] Lookup aliases detected: {aliases}", file=sys.stderr)

    # 7. Substitute
    deobfed = substitute_lookups(payload, lookup, aliases)

    # 8. Collapse string concatenations: "foo"+"bar" → "foobar"
    deobfed = fold_string_concat(deobfed)

    # 9. Strip scaffolding
    deobfed = strip_boilerplate(deobfed)

    return deobfed


# ---------------------------------------------------------------------------
# C2 extraction from deobfuscated code
# ---------------------------------------------------------------------------

_BENIGN_DOMAINS = {
    "bsc-dataseed.bnbchain.org", "bsc-dataseed1.binance.org",
    "bsc-dataseed2.binance.org", "bscscan.com", "api.bscscan.com",
    "bnbchain.org", "binance.org", "github.com", "npmjs.com", "nodejs.org",
}


def extract_c2_urls(js: str) -> list[dict]:
    """
    Extract potential C2 base URLs from deobfuscated JavaScript.
    Returns list of {base_url, extracted_from} dicts.
    """
    from urllib.parse import urlparse

    found: dict[str, dict] = {}

    def _add(raw: str, label: str) -> None:
        try:
            if "://" not in raw:
                raw = "http://" + raw
            parsed = urlparse(raw)
            base = f"{parsed.scheme}://{parsed.netloc}"
            if not parsed.netloc:
                return
            if any(d in parsed.netloc for d in _BENIGN_DOMAINS):
                return
            if base not in found:
                found[base] = {"base_url": base, "extracted_from": label}
        except Exception:
            pass

    # Full http/https URLs
    for m in re.finditer(r'https?://[^\s"\'\\,;)>]{6,}', js):
        _add(m.group(0), "full URL in deobfuscated code")

    # Quoted IP:port strings
    for m in re.finditer(
        r"""['"]((?:\d{1,3}\.){3}\d{1,3}(?::\d{2,5})?)['"]""", js
    ):
        ip = m.group(1)
        if not ip.startswith(("0.", "127.", "255.", "10.", "192.168.", "172.")):
            _add(ip, "IP:port string literal")

    # Quoted hostname:port strings
    for m in re.finditer(r"""['"]([a-zA-Z0-9][-a-zA-Z0-9.]{4,}:\d{2,5})['"]""", js):
        _add(m.group(1), "host:port string literal")

    return list(found.values())


# ---------------------------------------------------------------------------
# Scan JSON update
# ---------------------------------------------------------------------------

def update_scan_json(scan_path: Path, c2_servers: list[dict]) -> None:
    """Merge newly found C2 entries into infra_discovery.c2_servers."""
    data = json.loads(scan_path.read_text())
    disc = data.setdefault("infra_discovery", {})
    existing = {e["base_url"] for e in disc.get("c2_servers", [])}
    added = 0
    for c2 in c2_servers:
        if c2["base_url"] not in existing:
            disc.setdefault("c2_servers", []).append(c2)
            existing.add(c2["base_url"])
            added += 1
    if added:
        scan_path.write_text(json.dumps(data, indent=2))


# ---------------------------------------------------------------------------
# report.md update
# ---------------------------------------------------------------------------

def update_report(
    report_path: Path,
    c2_servers: list[dict],
    scan_target: str = "",
    discovery_date: str = "",
) -> list[str]:
    """
    Append newly discovered C2 IOC rows to the IOC table in report.md.

    Idempotent: skips any C2 whose IP is already present in the file.
    Returns list of base_urls that were actually added.
    """
    if not c2_servers or not report_path.exists():
        return []

    text = report_path.read_text()
    disc_date = discovery_date or date.today().isoformat()
    new_rows: list[str] = []
    added: list[str] = []

    for c2 in c2_servers:
        base_url = c2["base_url"]
        ip_m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", base_url)
        ip = ip_m.group(1) if ip_m else None

        # Skip if IP or full URL already documented
        if (ip and ip in text) or base_url in text:
            continue

        if not new_rows:
            # Section header — inserted once per run
            tag = f"New C2 discovery ({disc_date})"
            repo = Path(scan_target).name if scan_target else ""
            source = f"scanner discovery {disc_date}" + (f", repo `{repo}`" if repo else "")
            new_rows.append(f"| **{tag}** | | |")

        endpoint = f"{base_url}/api/errorMessage"
        ip_cell   = f"`{ip}`" if ip else f"`{base_url}`"
        url_cell  = f"`{endpoint}`"

        new_rows.append(
            f"| IP  | {ip_cell} | "
            f"Layer 2 C2 — confirmed via payload deobfuscation {disc_date} |"
        )
        new_rows.append(
            f"| URL | {url_cell} | "
            f"Beacon GET endpoint — polls every 5 s, sends hostname/MAC/OS, "
            f"executes response via `new Function` |"
        )
        added.append(base_url)

    if not new_rows:
        return []

    # Insert the rows just before the closing `---` separator of the IOC table
    insert_block = "\n".join(new_rows) + "\n"
    sep = "\n---\n"
    idx = text.rfind(sep)
    if idx != -1:
        text = text[:idx] + insert_block + text[idx:]
    else:
        text += "\n" + insert_block

    report_path.write_text(text)
    return added


# ---------------------------------------------------------------------------
# I/O helpers
# ---------------------------------------------------------------------------

def load_payload_from_json(path: Path, index: int = 0) -> tuple[str | None, str]:
    """
    Load payload_raw from a scan summary JSON produced by scan.py.
    Returns (payload_string, target_path).
    """
    try:
        data = json.loads(path.read_text())
    except Exception as exc:
        print(f"[!] Could not read JSON: {exc}", file=sys.stderr)
        return None, ""

    payloads = data.get("infra_discovery", {}).get("blockchain_payloads", [])
    if not payloads:
        print("[!] No blockchain_payloads found in JSON.", file=sys.stderr)
        return None, ""
    if index >= len(payloads):
        print(
            f"[!] --payload-index {index} out of range ({len(payloads)} payloads).",
            file=sys.stderr,
        )
        return None, ""

    raw = payloads[index].get("payload_raw") or payloads[index].get("payload")
    if not raw:
        print(f"[!] payload_raw is empty at index {index}.", file=sys.stderr)
        return None, ""

    return raw, data.get("target_path", "")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

_DEFAULT_REPORT = None

_GREEN = "\033[92m"
_RED   = "\033[91m"
_CYAN  = "\033[96m"
_BOLD  = "\033[1m"
_RESET = "\033[0m"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Deobfuscate obfuscator.io array-rotation JS payloads.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    src = parser.add_mutually_exclusive_group()
    src.add_argument(
        "--json", metavar="SCAN_JSON",
        help="Path to scan summary JSON (load payload_raw from infra_discovery)",
    )
    src.add_argument(
        "--file", metavar="JS_FILE",
        help="Path to a raw JavaScript payload file",
    )
    parser.add_argument(
        "--payload-index", type=int, default=0, metavar="N",
        help="Which blockchain_payload entry to deobfuscate (default: 0)",
    )
    parser.add_argument(
        "--out", metavar="OUTPUT_FILE",
        help="Write deobfuscated JS to this file instead of stdout",
    )
    parser.add_argument(
        "--report", metavar="REPORT_MD", default=_DEFAULT_REPORT,
        help="Path to report.md to update with new C2 IOCs (omit to skip report update)",
    )
    parser.add_argument(
        "--no-report", action="store_true",
        help="Skip updating report.md",
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true",
        help="Print extraction details to stderr",
    )
    parser.add_argument(
        "--lookup-only", action="store_true",
        help="Print the resolved lookup table and exit without substituting",
    )
    args = parser.parse_args()

    scan_json_path: Path | None = None
    scan_target = ""

    # ---- Load payload ----
    if args.json:
        scan_json_path = Path(args.json).expanduser().resolve()
        if not scan_json_path.exists():
            # Try relative to results/ dir
            candidate = Path(__file__).parent / "results" / args.json
            if candidate.exists():
                scan_json_path = candidate
            else:
                print(f"[!] Scan JSON not found: {args.json}", file=sys.stderr)
                sys.exit(1)
        payload, scan_target = load_payload_from_json(scan_json_path, args.payload_index)
    elif args.file:
        try:
            payload = Path(args.file).expanduser().resolve().read_text()
            scan_target = args.file
        except OSError as exc:
            print(f"[!] {exc}", file=sys.stderr)
            sys.exit(1)
    else:
        if sys.stdin.isatty():
            print(
                "Reading payload from stdin (pipe a JS file or use --json / --file) …",
                file=sys.stderr,
            )
        payload = sys.stdin.read()

    if not payload:
        print("[!] Empty payload.", file=sys.stderr)
        sys.exit(1)

    # ---- --lookup-only mode ----
    if args.lookup_only:
        result = extract_string_array(payload)
        if result is None:
            print("[!] Could not extract string array.", file=sys.stderr)
            sys.exit(1)
        arr, base = result
        target = extract_rotation_target(payload)
        formula_py = extract_hash_formula_py(payload, base) if target else None
        rot_result = find_rotation(arr, target, formula_py) if (target and formula_py) else None
        if rot_result:
            rotation, rotated = rot_result
            lookup = build_lookup(rotated, base)
            print(f"# Rotation: {rotation}  BASE: 0x{base:02X}  TARGET: 0x{target:X}")
            for k, v in sorted(lookup.items()):
                print(f"  0x{k:02X}  →  {v!r}")
        else:
            print("[!] Could not find valid rotation.", file=sys.stderr)
            sys.exit(1)
        return

    # ---- Deobfuscate ----
    deobfuscated = deobfuscate(payload, verbose=args.verbose)

    # ---- Write output ----
    if args.out:
        Path(args.out).write_text(deobfuscated)
        print(f"[*] Deobfuscated JS written to: {args.out}", file=sys.stderr)
    else:
        print(deobfuscated)

    # ---- Extract C2 servers ----
    c2_servers = extract_c2_urls(deobfuscated)

    if c2_servers:
        print(f"\n{_BOLD}[C2 servers extracted]{_RESET}", file=sys.stderr)
        for c2 in c2_servers:
            print(f"  {_GREEN}{c2['base_url']}{_RESET}  (from: {c2['extracted_from']})",
                  file=sys.stderr)
    else:
        print("\n[!] No C2 servers extracted from deobfuscated code.", file=sys.stderr)

    # ---- Update scan JSON ----
    if scan_json_path and c2_servers:
        update_scan_json(scan_json_path, c2_servers)
        print(f"[*] {_CYAN}Scan JSON updated{_RESET}: {scan_json_path.name}", file=sys.stderr)

    # ---- Update report.md ----
    if not args.no_report and c2_servers:
        report_path = Path(args.report).expanduser().resolve()
        if not report_path.exists():
            print(
                f"[!] report.md not found at {report_path} — "
                "pass --report PATH or --no-report to skip.",
                file=sys.stderr,
            )
        else:
            added = update_report(
                report_path,
                c2_servers,
                scan_target=scan_target,
                discovery_date=date.today().isoformat(),
            )
            if added:
                print(
                    f"[*] {_GREEN}report.md updated{_RESET}: added IOC rows for "
                    + ", ".join(added),
                    file=sys.stderr,
                )
            else:
                print(
                    f"[*] {_CYAN}report.md{_RESET}: all discovered C2 IPs already "
                    "documented — no changes.",
                    file=sys.stderr,
                )


if __name__ == "__main__":
    main()
