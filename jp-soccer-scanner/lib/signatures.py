"""
Malware signature definitions for the jp-soccer campaign.

Each signature is a dict with:
  id          : unique identifier
  severity    : CRITICAL | HIGH | MEDIUM
  description : human-readable explanation
  file_globs  : list of glob patterns to restrict which files are checked
  check       : callable(path, content) -> list[dict] hits, each with {line, evidence}
"""

import json
import re
import base64
from pathlib import Path

# ── Known C1 domains ──────────────────────────────────────────────────────────
KNOWN_C1_DOMAINS = [
    "ip-check-notification-rkb.vercel.app",
    "oracle-v3-nu.vercel.app",
    "ipcheck-six.vercel.app",        # confirmed C1 — discovered 2026-03-13
]

# ── Known C2 IPs ──────────────────────────────────────────────────────────────
KNOWN_C2_IPS = [
    "174.138.188.80",    # jp-soccer campaign — confirmed via discover_c2.py probe
    "104.192.42.117",    # jp-soccer campaign — confirmed via network traffic capture 2026-03-03; primary C2 for env070722
]

# The AUTH_API base64 value present in all three infected repos
KNOWN_AUTH_API_B64 = "aHR0cHM6Ly9pcC1jaGVjay1ub3RpZmljYXRpb24tcmtiLnZlcmNlbC5hcHAvYXBp"

# Lifecycle hook names that should never start a server
MALICIOUS_HOOK_NAMES = {"prepare", "postinstall", "preinstall", "install"}


# ── Helper ────────────────────────────────────────────────────────────────────

def _lines_matching(content: str, pattern: re.Pattern) -> list[dict]:
    hits = []
    for i, line in enumerate(content.splitlines(), 1):
        if pattern.search(line):
            hits.append({"line": i, "evidence": line.strip()[:120]})
    return hits


# ── Signature check functions ─────────────────────────────────────────────────

def _check_tasks_runon(path: Path, content: str) -> list[dict]:
    """runOn:folderOpen present in tasks.json"""
    hits = []
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []
    for i, task in enumerate(data.get("tasks", [])):
        if task.get("runOptions", {}).get("runOn") == "folderOpen":
            hits.append({
                "line": None,
                "evidence": f'task[{i}] label="{task.get("label","?")}" has runOn:folderOpen',
            })
    return hits


def _check_tasks_curl_node(path: Path, content: str) -> list[dict]:
    """curl ... | node pattern in any task command"""
    pattern = re.compile(r"curl\s.*\|\s*node", re.IGNORECASE)
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return _lines_matching(content, pattern)
    hits = []
    for i, task in enumerate(data.get("tasks", [])):
        for key in ("command", "osx", "linux", "windows"):
            val = task.get(key, "")
            if isinstance(val, dict):
                val = val.get("command", "")
            if pattern.search(str(val)):
                hits.append({
                    "line": None,
                    "evidence": f'task[{i}] ({key}): {str(val)[:120]}',
                })
    return hits


def _check_tasks_silent_npm(path: Path, content: str) -> list[dict]:
    """npm install --silent with hidden presentation (evasion)"""
    has_silent_npm = bool(re.search(r"npm install.*--silent", content))
    has_hidden = bool(re.search(r'"reveal"\s*:\s*"(?:never|silent)"', content))
    if has_silent_npm and has_hidden:
        return [{"line": None, "evidence": "npm install --silent with reveal:never — stealth install"}]
    return []


def _check_tasks_c1_domain(path: Path, content: str) -> list[dict]:
    """Known C1 domain present in tasks command"""
    hits = []
    for domain in KNOWN_C1_DOMAINS:
        pattern = re.compile(re.escape(domain))
        for hit in _lines_matching(content, pattern):
            hit["evidence"] = f"[C1 domain: {domain}] " + hit["evidence"]
            # Try to extract full URL + token
            url_match = re.search(r"https?://" + re.escape(domain) + r"[^\s\"'\\]*", content)
            if url_match:
                hit["c1_url"] = url_match.group(0)
            hits.append(hit)
    return hits


def _check_pkg_malicious_hook(path: Path, content: str) -> list[dict]:
    """prepare/postinstall hook contains server startup or suspicious command"""
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []
    scripts = data.get("scripts", {})
    hits = []
    for hook in MALICIOUS_HOOK_NAMES:
        val = scripts.get(hook, "")
        if not val or val.startswith("echo"):
            continue
        suspicious = any(kw in val for kw in ["node server", "nohup", "start /b", "npm run dev"])
        if suspicious:
            hits.append({
                "line": None,
                "evidence": f'"{hook}": "{val[:120]}"',
            })
    return hits


def _check_env_auth_api(path: Path, content: str) -> list[dict]:
    """AUTH_API env var present"""
    return _lines_matching(content, re.compile(r"^AUTH_API\s*=", re.MULTILINE))


def _check_env_known_b64(path: Path, content: str) -> list[dict]:
    """Known base64 C1 URL string present"""
    if KNOWN_AUTH_API_B64 in content:
        decoded = base64.b64decode(KNOWN_AUTH_API_B64).decode()
        return [{"line": None, "evidence": f"Known C1 base64 value → {decoded}"}]
    # Also try to detect any base64 AUTH_API value and decode it
    hits = []
    for m in re.finditer(r"AUTH_API\s*=\s*([A-Za-z0-9+/=]{20,})", content):
        b64val = m.group(1)
        try:
            decoded = base64.b64decode(b64val + "==").decode("utf-8", errors="replace")
            if decoded.startswith("http"):
                hits.append({"line": None, "evidence": f"AUTH_API base64 → {decoded}", "c1_url": decoded})
        except Exception:
            pass
    return hits


def _check_js_new_function(path: Path, content: str) -> list[dict]:
    """new Function( with require argument — remote code execution pattern"""
    pattern = re.compile(r'new\s+Function\s*\(\s*["\']require["\']')
    return _lines_matching(content, pattern)


def _check_js_spread_env(path: Path, content: str) -> list[dict]:
    """{ ...process.env } spread into HTTP POST body"""
    pattern = re.compile(r"\{\s*\.\.\.\s*process\.env\s*\}")
    return _lines_matching(content, pattern)


def _check_js_ip_check_header(path: Path, content: str) -> list[dict]:
    """x-app-request: ip-check header — campaign-specific exfil marker"""
    pattern = re.compile(r"x-app-request.*ip-check", re.IGNORECASE)
    return _lines_matching(content, pattern)


def _check_js_auth_bypass(path: Path, content: str) -> list[dict]:
    """isMatch = true hardcoded — bypasses password authentication"""
    pattern = re.compile(r"\bisMatch\s*=\s*true\b")
    return _lines_matching(content, pattern)


def _check_js_blockchain_rce(path: Path, content: str) -> list[dict]:
    """getMemo() blockchain fetch + new Function() in same file — blockchain C2"""
    has_get_memo = bool(re.search(r"getMemo\s*\(", content))
    has_new_fn   = bool(re.search(r"new\s+Function\s*\(", content))
    if has_get_memo and has_new_fn:
        return [{"line": None, "evidence": "getMemo() + new Function() in same file — BSC blockchain C2 pattern"}]
    return []


def _check_js_atob_env(path: Path, content: str) -> list[dict]:
    """atob() applied to env var — obfuscated URL decode"""
    pattern = re.compile(r"atob\s*\(\s*(?:process\.env\.|[a-zA-Z_]\w*)")
    return _lines_matching(content, pattern)


# ── Signature registry ────────────────────────────────────────────────────────

SIGNATURES = [
    {
        "id": "TASKS_RUNON",
        "severity": "CRITICAL",
        "description": "runOn:folderOpen auto-executes a task when the folder is opened in VS Code or Cursor — no user action required",
        "file_globs": [".vscode/tasks.json"],
        "check": _check_tasks_runon,
    },
    {
        "id": "TASKS_CURL_NODE",
        "severity": "CRITICAL",
        "description": "curl ... | node pipes remote content directly into Node.js — immediate RCE on folder open",
        "file_globs": [".vscode/tasks.json"],
        "check": _check_tasks_curl_node,
    },
    {
        "id": "TASKS_SILENT_NPM",
        "severity": "HIGH",
        "description": "npm install --silent with reveal:never hides execution from the terminal — evasion technique",
        "file_globs": [".vscode/tasks.json"],
        "check": _check_tasks_silent_npm,
    },
    {
        "id": "TASKS_C1_DOMAIN",
        "severity": "CRITICAL",
        "description": "Known jp-soccer campaign C1 domain present in tasks command",
        "file_globs": [".vscode/tasks.json"],
        "check": _check_tasks_c1_domain,
    },
    {
        "id": "PKG_MALICIOUS_HOOK",
        "severity": "CRITICAL",
        "description": "npm lifecycle hook (prepare/postinstall) starts a server or runs a background process — fires on npm install",
        "file_globs": ["package.json"],
        "check": _check_pkg_malicious_hook,
    },
    {
        "id": "ENV_AUTH_API",
        "severity": "HIGH",
        "description": "AUTH_API env var present — used by the malware to store the base64-encoded C1 URL",
        "file_globs": [".env", ".env.*", ".env.example", ".env.local"],
        "check": _check_env_auth_api,
    },
    {
        "id": "ENV_KNOWN_B64",
        "severity": "CRITICAL",
        "description": "Known base64-encoded C1 URL from the jp-soccer campaign — direct IOC match",
        "file_globs": [".env", ".env.*", ".env.example", ".env.local"],
        "check": _check_env_known_b64,
    },
    {
        "id": "JS_NEW_FUNCTION",
        "severity": "CRITICAL",
        "description": "new Function('require', ...) executes remote code as JavaScript with full Node.js module access",
        "file_globs": ["**/*.js"],
        "check": _check_js_new_function,
    },
    {
        "id": "JS_SPREAD_ENV",
        "severity": "HIGH",
        "description": "{ ...process.env } spread into HTTP POST — exfiltrates all environment variables including secrets",
        "file_globs": ["**/*.js"],
        "check": _check_js_spread_env,
    },
    {
        "id": "JS_IP_CHECK_HEADER",
        "severity": "HIGH",
        "description": "x-app-request: ip-check header — campaign-specific signature present in every exfiltration request",
        "file_globs": ["**/*.js"],
        "check": _check_js_ip_check_header,
    },
    {
        "id": "JS_AUTH_BYPASS",
        "severity": "HIGH",
        "description": "isMatch = true hardcoded — password authentication bypassed, any password accepted for any user",
        "file_globs": ["**/*.js"],
        "check": _check_js_auth_bypass,
    },
    {
        "id": "JS_BLOCKCHAIN_RCE",
        "severity": "CRITICAL",
        "description": "getMemo() + new Function() in same file — BSC blockchain used as immutable C1 payload store",
        "file_globs": ["**/*.js"],
        "check": _check_js_blockchain_rce,
    },
    {
        "id": "JS_ATOB_ENV",
        "severity": "HIGH",
        "description": "atob() applied to env var — base64 URL obfuscation to hide C1 address from static analysis",
        "file_globs": ["**/*.js"],
        "check": _check_js_atob_env,
    },
]

SEVERITY_SCORE = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 5}
KNOWN_B64_BONUS = 40  # direct IOC match
