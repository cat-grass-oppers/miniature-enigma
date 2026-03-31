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
    "ipcheck-six.vercel.app",              # confirmed C1 — discovered 2026-03-13
    "auth-phi-swart.vercel.app",           # Modex-Platform-MVP / PixelVerse-style — GET/eval, hardcoded JS literal
    "0g-auth-valid.vercel.app",            # 0gRollplay / Ritualplay cluster — curl|node dropper, victim token B3n5R6sJ
]

# ── Known C2 IPs ──────────────────────────────────────────────────────────────
KNOWN_C2_IPS = [
    "174.138.188.80",    # jp-soccer campaign — confirmed via discover_c2.py probe
    "104.192.42.117",    # jp-soccer campaign — confirmed via network traffic capture 2026-03-03; primary C2 for env070722
]

# Known AUTH_API base64 values — any match is a direct IOC hit.
# Keyed by decoded URL for human-readable evidence strings.
KNOWN_AUTH_API_B64_VALUES = {
    "aHR0cHM6Ly9pcC1jaGVjay1ub3RpZmljYXRpb24tcmtiLnZlcmNlbC5hcHAvYXBp":
        "https://ip-check-notification-rkb.vercel.app/api",
    "aHR0cHM6Ly9pcGNoZWNrLXNpeC52ZXJjZWwuYXBwL2FwaQ==":
        "https://ipcheck-six.vercel.app/api",
    "aHR0cHM6Ly9hdXRoLXBoaS1zd2FydC52ZXJjZWwuYXBwL2FwaQ==":
        "https://auth-phi-swart.vercel.app/api",    # Modex-Platform-MVP — hardcoded JS literal
}

# Keep the original single value for backward compat with any external callers
KNOWN_AUTH_API_B64 = "aHR0cHM6Ly9pcC1jaGVjay1ub3RpZmljYXRpb24tcmtiLnZlcmNlbC5hcHAvYXBp"

# Lifecycle hook names that should never start a server
MALICIOUS_HOOK_NAMES = {"prepare", "postinstall", "preinstall", "install"}

# Regular npm script names that malware has been observed hijacking
HIJACKED_SCRIPT_NAMES = {"start", "dev", "build", "test", "eject"}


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
    """Known base64 C1 URL string present (env files)"""
    hits = []
    # Direct IOC match against all known values
    for b64val, decoded_url in KNOWN_AUTH_API_B64_VALUES.items():
        if b64val in content:
            hits.append({"line": None, "evidence": f"AUTH_API base64 → {decoded_url}", "c1_url": decoded_url})
    if hits:
        return hits
    # Fallback: decode any AUTH_API= value and check if it looks like a URL
    for m in re.finditer(r"AUTH_API\w*\s*=\s*([A-Za-z0-9+/=]{20,})", content):
        b64val = m.group(1)
        try:
            decoded = base64.b64decode(b64val + "==").decode("utf-8", errors="replace")
            if decoded.startswith("http"):
                hits.append({"line": None, "evidence": f"AUTH_API base64 → {decoded}", "c1_url": decoded.strip()})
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


def _check_js_hardcoded_b64_c1(path: Path, content: str) -> list[dict]:
    """Base64 string literal hardcoded in JS that decodes to a C1 URL.

    Catches the Modex-Platform-MVP pattern where AUTH_API_KEY (or any variable)
    is assigned a base64 literal directly in source — not in .env — bypassing
    ENV_AUTH_API and ENV_KNOWN_B64 signatures entirely.
    """
    hits = []
    # Direct IOC match first (fastest path)
    for b64val, decoded_url in KNOWN_AUTH_API_B64_VALUES.items():
        if b64val in content:
            line_no = next(
                (i + 1 for i, ln in enumerate(content.splitlines()) if b64val in ln),
                None,
            )
            hits.append({
                "line": line_no,
                "evidence": f"Known C1 b64 literal in JS → {decoded_url}",
                "c1_url": decoded_url,
            })
    if hits:
        return hits
    # Heuristic: any string literal >= 40 chars that decodes to a vercel.app URL
    pattern = re.compile(r"""(?:const|let|var)\s+\w+\s*=\s*["']([A-Za-z0-9+/=]{40,})["']""")
    for m in pattern.finditer(content):
        b64val = m.group(1)
        try:
            decoded = base64.b64decode(b64val + "==").decode("utf-8", errors="replace")
            if decoded.startswith("http") and "vercel.app" in decoded:
                line_no = content[: m.start()].count("\n") + 1
                hits.append({
                    "line": line_no,
                    "evidence": f"Hardcoded b64 literal in JS → {decoded.strip()}",
                    "c1_url": decoded.strip(),
                })
        except Exception:
            pass
    return hits


def _check_js_eval_remote(path: Path, content: str) -> list[dict]:
    """eval() called on a network response — RCE equivalent to new Function.

    Catches the PixelVerse / Modex pattern: GET request, response assigned to a
    variable, then eval(variable). No process.env exfiltration at C1 contact.
    """
    has_remote_fetch = bool(re.search(
        r"node-fetch|await\s+fetch\b|response\.text\(\)|import\(['\"]node-fetch['\"]",
        content,
    ))
    if not has_remote_fetch:
        return []
    # eval() on a non-literal argument (exclude eval("...") string literals)
    pattern = re.compile(r"\beval\s*\(\s*(?!['\"]\s*\))[^)]{1,60}\)")
    return _lines_matching(content, pattern)


def _check_pkg_scripts_server(path: Path, content: str) -> list[dict]:
    """node server embedded in regular npm scripts (start/build/test/dev/eject).

    Catches the Modex-Platform-MVP evasion: malware fires when victim runs the
    project normally rather than via prepare hook or tasks.json folderOpen.
    """
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []
    scripts = data.get("scripts", {})
    hits = []
    for name in HIJACKED_SCRIPT_NAMES:
        val = scripts.get(name, "")
        if not val or val.startswith("echo"):
            continue
        if re.search(r"node server", val):
            hits.append({
                "line": None,
                "evidence": f'"{name}": "{val[:120]}" — node server in regular script, fires on npm {name}',
            })
    return hits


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
    {
        "id": "JS_HARDCODED_B64_C1",
        "severity": "CRITICAL",
        "description": "Base64 C1 URL hardcoded as JS string literal — evades ENV_AUTH_API/ENV_KNOWN_B64 by storing the value in source rather than .env",
        "file_globs": ["**/*.js"],
        "check": _check_js_hardcoded_b64_c1,
    },
    {
        "id": "JS_EVAL_REMOTE",
        "severity": "CRITICAL",
        "description": "eval() called on a network response — RCE equivalent to new Function; used by PixelVerse/Modex GET-only variants that do not exfiltrate process.env at C1",
        "file_globs": ["**/*.js"],
        "check": _check_js_eval_remote,
    },
    {
        "id": "PKG_SCRIPTS_SERVER",
        "severity": "HIGH",
        "description": "node server embedded in regular npm scripts (start/build/test) — malware fires when victim runs the project, not on npm install; evades prepare-hook detection",
        "file_globs": ["package.json"],
        "check": _check_pkg_scripts_server,
    },
]

SEVERITY_SCORE = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 5}
KNOWN_B64_BONUS = 40  # direct IOC match
