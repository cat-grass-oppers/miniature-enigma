#!/usr/bin/env python3
"""
discover_c1.py — Probe npoint-challenge C1 servers and analyze payloads.

Given a scan result JSON, extracts the C1 URL from decoded base64 env vars
and probes the endpoint to:
  1. Confirm the C1 is live
  2. Download and hash the payload
  3. Analyze the payload structure
  4. Extract any embedded C2 addresses

Usage:
    python3 discover_c1.py results/scan-<timestamp>.json
    python3 discover_c1.py results/scan-<timestamp>.json --trace
    python3 discover_c1.py results/scan-<timestamp>.json --save-payload
    python3 discover_c1.py --c1-url https://api.npoint.io/31bccfbf4ee2732207a4
"""

import argparse
import base64
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

try:
    import requests
except ImportError:
    print("Error: requests library required. Install with: pip3 install requests")
    sys.exit(1)


def extract_c1_from_scan(scan_path):
    """Extract C1 URL from scan results."""
    with open(scan_path) as f:
        scan = json.load(f)

    c1_urls = []
    headers = {}

    for hit in scan.get("hits", []):
        # Look for decoded base64 URLs
        if hit["signature"] == "B64_DECODED_URL":
            match = hit.get("match", "")
            if "→" in match:
                url = match.split("→")[-1].strip()
                if url.startswith("http"):
                    c1_urls.append(url)

        # Look for known C1 URLs
        if hit["signature"] == "KNOWN_C1_URL":
            desc = hit.get("description", "")
            url_match = re.search(r"https?://[^\s]+", desc)
            if url_match:
                c1_urls.append(url_match.group(0))

        # Look for header info
        if hit["signature"] == "ENV_DB_ACCESS_KEY":
            match = hit.get("match", "")
            b64 = re.search(r"[A-Za-z0-9+/=]{4,}", match)
            if b64:
                try:
                    headers["header_name"] = base64.b64decode(b64.group()).decode()
                except Exception:
                    pass

        if hit["signature"] == "ENV_DB_ACCESS_VALUE":
            match = hit.get("match", "")
            b64 = re.search(r"[A-Za-z0-9+/=]{4,}", match)
            if b64:
                try:
                    headers["header_value"] = base64.b64decode(b64.group()).decode()
                except Exception:
                    pass

    return list(set(c1_urls)), headers


def probe_c1(url, headers=None, trace=False):
    """Probe a C1 URL and return the response."""
    print(f"\n  Probing C1: {url}")

    req_headers = {"User-Agent": "Mozilla/5.0"}
    if headers and "header_name" in headers and "header_value" in headers:
        req_headers[headers["header_name"]] = headers["header_value"]
        print(f"  Auth header: {headers['header_name']}: {headers['header_value']}")

    if trace:
        print(f"\n  ── REQUEST ──")
        print(f"  GET {url}")
        for k, v in req_headers.items():
            print(f"  {k}: {v}")

    try:
        resp = requests.get(url, headers=req_headers, timeout=15)
    except requests.exceptions.RequestException as e:
        print(f"  ❌ Connection failed: {e}")
        return None

    if trace:
        print(f"\n  ── RESPONSE ──")
        print(f"  Status: {resp.status_code}")
        for k, v in resp.headers.items():
            print(f"  {k}: {v}")
        print(f"  Body length: {len(resp.content)} bytes")
        if len(resp.content) < 500:
            print(f"  Body: {resp.text[:500]}")

    print(f"  Status: {resp.status_code}")
    print(f"  Content-Type: {resp.headers.get('Content-Type', 'unknown')}")
    print(f"  Response size: {len(resp.content):,} bytes")

    return resp


def analyze_payload(resp):
    """Analyze the C1 response payload."""
    results = {
        "status_code": resp.status_code,
        "content_type": resp.headers.get("Content-Type", "unknown"),
        "response_size": len(resp.content),
        "is_live": resp.status_code == 200,
    }

    if resp.status_code != 200:
        print(f"  ⚠️  C1 returned {resp.status_code} — may be down or IP-gated")
        return results

    # Hash the response
    results["sha256"] = hashlib.sha256(resp.content).hexdigest()
    results["md5"] = hashlib.md5(resp.content).hexdigest()
    print(f"  SHA256: {results['sha256']}")
    print(f"  MD5: {results['md5']}")

    # Try to parse as JSON
    try:
        data = resp.json()
        results["is_json"] = True

        if "cookie" in data:
            payload = data["cookie"]
            results["has_cookie_field"] = True
            results["payload_size"] = len(payload)
            results["payload_sha256"] = hashlib.sha256(payload.encode()).hexdigest()

            print(f"\n  ✅ JSON response with 'cookie' field — CONFIRMED npoint-challenge payload")
            print(f"  Payload size: {len(payload):,} chars")
            print(f"  Payload SHA256: {results['payload_sha256']}")

            # Quick payload analysis
            analyze_js_payload(payload, results)
        else:
            results["has_cookie_field"] = False
            print(f"  JSON keys: {list(data.keys())[:10]}")

    except json.JSONDecodeError:
        results["is_json"] = False
        # Check if it's raw JS
        text = resp.text[:200]
        if "function" in text or "var " in text or "const " in text:
            results["is_raw_js"] = True
            print(f"  Raw JavaScript payload detected")
            analyze_js_payload(resp.text, results)

    return results


def analyze_js_payload(code, results):
    """Analyze a JavaScript payload for malware indicators."""
    results["payload_analysis"] = {}
    pa = results["payload_analysis"]

    # Count functions
    func_count = len(re.findall(r"function\s+\w+", code))
    pa["function_count"] = func_count
    print(f"  Functions: ~{func_count}")

    # Check for obfuscator.io patterns
    if re.search(r"\\x[0-9a-f]{2}", code):
        pa["hex_escape_obfuscation"] = True
        print(f"  Obfuscation: hex-escaped strings detected")

    # Check for string array
    string_array_match = re.search(r"const\s+\w+\s*=\s*\[(['\"]\\x|['\"][A-Za-z0-9+/])", code)
    if string_array_match:
        pa["has_string_array"] = True
        # Count entries
        array_start = code.find("[", string_array_match.start())
        entry_count = code[array_start:array_start+100000].count("','") + 1
        pa["string_array_entries"] = entry_count
        print(f"  String array: ~{entry_count} entries")

    # Check for anti-sandbox
    if "toString" in code and "newState" in code:
        pa["anti_sandbox"] = True
        print(f"  Anti-sandbox: detected (toString/newState pattern)")

    # Check for known API patterns
    for pattern, name in [
        (r"process\.env", "process.env access"),
        (r"child_process|execSync|spawn", "command execution"),
        (r"fs\.|readFile|writeFile|readdir", "filesystem access"),
        (r"os\.|hostname|platform|homedir", "system reconnaissance"),
        (r"crypto\.", "cryptographic operations"),
        (r"axios|fetch|http\.|https\.", "network requests"),
    ]:
        if re.search(pattern, code):
            pa[name] = True
            print(f"  Capability: {name}")

    # Check for daemonization
    if "max-old-space-size" in code or "/dev/null" in code:
        pa["daemonization"] = True
        print(f"  Daemonization: detected")


def main():
    parser = argparse.ArgumentParser(
        description="Probe npoint-challenge C1 and analyze payload"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("scan_result", nargs="?", help="Path to scan result JSON")
    group.add_argument("--c1-url", help="Probe a C1 URL directly")
    parser.add_argument("--trace", action="store_true", help="Print full request/response")
    parser.add_argument("--save-payload", action="store_true", help="Save payload to file")
    parser.add_argument("--header-name", default=None, help="Custom header name for C1 auth")
    parser.add_argument("--header-value", default=None, help="Custom header value for C1 auth")
    parser.add_argument("--output-dir", "-o", default="results", help="Output directory")
    args = parser.parse_args()

    print(f"\n{'='*70}")
    print(f"  npoint-challenge C1 Discovery")
    print(f"{'='*70}")

    # Get C1 URL
    if args.c1_url:
        c1_urls = [args.c1_url]
        headers = {}
        if args.header_name and args.header_value:
            headers = {"header_name": args.header_name, "header_value": args.header_value}
    else:
        c1_urls, headers = extract_c1_from_scan(args.scan_result)

    if not c1_urls:
        print("  No C1 URLs found in scan results.")
        print("  Use --c1-url to specify manually.")
        sys.exit(1)

    # Probe each C1
    all_results = []
    for url in c1_urls:
        resp = probe_c1(url, headers, args.trace)
        if resp:
            analysis = analyze_payload(resp)
            analysis["c1_url"] = url
            analysis["probe_time"] = datetime.now(timezone.utc).isoformat()
            all_results.append(analysis)

            # Save payload if requested
            if args.save_payload and resp.status_code == 200:
                os.makedirs(args.output_dir, exist_ok=True)
                payload_path = os.path.join(args.output_dir, f"payload-{hashlib.md5(url.encode()).hexdigest()[:8]}.json")
                with open(payload_path, "wb") as f:
                    f.write(resp.content)
                print(f"\n  Payload saved to: {payload_path}")

    # Save probe results
    os.makedirs(args.output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    result_path = os.path.join(args.output_dir, f"c1-probe-{timestamp}.json")
    with open(result_path, "w") as f:
        json.dump(all_results, f, indent=2)

    print(f"\n  Probe results saved to: {result_path}")
    print(f"{'='*70}\n")


if __name__ == "__main__":
    main()