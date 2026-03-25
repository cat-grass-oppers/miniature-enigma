"""
Malware signature definitions for the npoint-challenge campaign.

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

# Known malicious base64 values
KNOWN_B64_URLS = {
    # npoint-challenge
    "aHR0cHM6Ly9hcGkubnBvaW50LmlvLzMxYmNjZmJmNGVlMjczMjIwN2E0": "https://api.npoint.io/31bccfbf4ee2732207a4",
    # jp-soccer variants
    "aHR0cHM6Ly9pcC1jaGVjay1ub3RpZmljYXRpb24tcmtiLnZlcmNlbC5hcHAvYXBp": "https://ip-check-notification-rkb.vercel.app/api",
    "aHR0cHM6Ly9pcGNoZWNrLXNpeC52ZXJjZWwuYXBwL2FwaQ==": "https://ipcheck-six.vercel.app/api",
    "aHR0cHM6Ly9pcC1jaGVjay1wYy52ZXJjZWwuYXBwL2FwaQ==": "https://ip-check-pc.vercel.app/api",
}

KNOWN_C2_IPS = [
    "144.172.101.96",  # npoint-challenge
    "88.99.212.230",   # jp-soccer
    "104.192.42.117",  # jp-soccer
    "174.138.188.80",  # jp-soccer
    "163.245.194.216", # bet-poker
]


# ── Helper ────────────────────────────────────────────────────────────────────

def _lines_matching(content: str, pattern: re.Pattern) -> list[dict]:
    hits = []
    for i, line in enumerate(content.splitlines(), 1):
        if pattern.search(line):
            hits.append({"line": i, "evidence": line.strip()[:120]})
    return hits


# ── Signature check functions ─────────────────────────────────────────────────

def _check_tasks_runon(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"runOn.*folderOpen"))

def _check_tasks_silent_npm(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"npm\s+install.*--silent|--silent.*npm\s+install"))

def _check_tasks_curl_node(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"curl.*\|\s*(node|bash)|wget.*\|\s*(node|bash)"))

def _check_pkg_malicious_hook(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r'"(prepare|preinstall|postinstall)"\s*:\s*".*node\s+server|"(prepare|preinstall|postinstall)"\s*:\s*".*\|'))

def _check_env_db_api_key(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"DB_API_KEY\s*=\s*[\"']?[A-Za-z0-9+/=]{20,}"))

def _check_env_db_access_key(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"DB_ACCESS_KEY\s*=\s*[\"']?[A-Za-z0-9+/=]{10,}"))

def _check_env_db_access_value(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"DB_ACCESS_VALUE\s*=\s*[\"']?[A-Za-z0-9+/=]{4,}"))

def _check_env_auth_api(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"AUTH_API\s*=\s*[A-Za-z0-9+/=]{20,}"))

def _check_env_known_npoint_b64(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"aHR0cHM6Ly9hcGkubnBvaW50LmlvLzMxYmNjZmJmNGVlMjczMjIwN2E0"))

def _check_js_new_function_require(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"new\s+Function\s*\(\s*[\"']require[\"']"))

def _check_js_auth_bypass(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"const\s+isMatch\s*=\s*true"))

def _check_js_get_cookie(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"(function\s+getCookie|const\s+getCookie|getCookie\s*=\s*)"))

def _check_js_error_handler_exec(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"errorHandler\s*\([^)]*\)\s*[;{]"))

def _check_js_atob_env(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"atob\s*\(\s*process\.env\.|atob\s*\(\s*[A-Za-z_]+\.env\."))

def _check_js_spread_env(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"\{\s*\.\.\.process\.env\s*\}"))

def _check_js_ip_check_header(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"x-app-request.*ip-check|ip-check.*x-app-request", re.IGNORECASE))

def _check_js_secret_header(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"x-secret-header|x\.secret\.header"))

def _check_js_blockchain_rce(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"getMemo\s*\(|getmemo\s*\("))

def _check_js_startup_call(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"^getCookie\(\)|^validateApiKey\(\)|^verify\(", re.MULTILINE))

def _check_structure_middleware_loader(path: Path, content: str) -> list[dict]:
    return _lines_matching(content, re.compile(r"getCookie|getApiKey|fetchPayload|loadModule"))

def _check_structure_env_committed(path: Path, content: str) -> list[dict]:
    return [{"line": None, "evidence": "(file exists)"}]

def _check_extra_b64_decoded(path: Path, content: str) -> list[dict]:
    hits = []
    # Check for known base64 URLs
    for b64_val, decoded_url in KNOWN_B64_URLS.items():
        if b64_val in content:
            # We don't have line exactness here efficiently, we just yield a generic match or find it
            idx = content.find(b64_val)
            line_num = content[:idx].count("\\n") + 1 if idx != -1 else None
            hits.append({
                "id_override": "KNOWN_C1_URL",
                "severity_override": "CRITICAL",
                "description_override": f"Known malicious C1 URL detected: {decoded_url}",
                "line": line_num,
                "evidence": f"{b64_val}",
            })

    # Try to decode any base64-looking env values
    for match in re.finditer(r'(?:DB_API_KEY|AUTH_API|DB_ACCESS_KEY|DB_ACCESS_VALUE)\s*=\s*["\']?([A-Za-z0-9+/=]{10,})', content):
        b64_val = match.group(1).strip("\"'")
        try:
            decoded = base64.b64decode(b64_val).decode("utf-8", errors="replace")
            if decoded.startswith("http") or "." in decoded:
                line_num = content[:match.start()].count("\\n") + 1
                hits.append({
                    "id_override": "B64_DECODED_URL",
                    "severity_override": "CRITICAL",
                    "description_override": f"Base64 env var decodes to: {decoded}",
                    "line": line_num,
                    "evidence": f"{b64_val[:40]}... → {decoded}",
                    "c1_url": decoded if decoded.startswith("http") else None
                })
        except Exception:
            pass

    return hits


# ── Signature registry ────────────────────────────────────────────────────────

JS_GLOBS = ["**/*.js", "**/*.ts", "**/*.cjs", "**/*.mjs", "**/*.json"]
ENV_GLOBS = [".env", ".env.*", ".env.local"]

SIGNATURES = [
    {
        "id": "TASKS_RUNON",
        "severity": "CRITICAL",
        "description": "tasks.json with runOn:folderOpen — zero-click execution",
        "file_globs": [".vscode/tasks.json"],
        "check": _check_tasks_runon,
    },
    {
        "id": "TASKS_SILENT_NPM",
        "severity": "HIGH",
        "description": "tasks.json runs npm install silently",
        "file_globs": [".vscode/tasks.json"],
        "check": _check_tasks_silent_npm,
    },
    {
        "id": "TASKS_CURL_NODE",
        "severity": "CRITICAL",
        "description": "tasks.json pipes curl/wget output to node/bash",
        "file_globs": [".vscode/tasks.json"],
        "check": _check_tasks_curl_node,
    },
    {
        "id": "PKG_MALICIOUS_HOOK",
        "severity": "CRITICAL",
        "description": "package.json prepare/preinstall/postinstall hook runs server or suspicious script",
        "file_globs": ["package.json"],
        "check": _check_pkg_malicious_hook,
    },
    {
        "id": "ENV_DB_API_KEY",
        "severity": "CRITICAL",
        "description": ".env contains DB_API_KEY with base64-encoded URL (npoint-challenge C1 pattern)",
        "file_globs": ENV_GLOBS,
        "check": _check_env_db_api_key,
    },
    {
        "id": "ENV_DB_ACCESS_KEY",
        "severity": "HIGH",
        "description": ".env contains DB_ACCESS_KEY (base64-encoded header name)",
        "file_globs": ENV_GLOBS,
        "check": _check_env_db_access_key,
    },
    {
        "id": "ENV_DB_ACCESS_VALUE",
        "severity": "HIGH",
        "description": ".env contains DB_ACCESS_VALUE (base64-encoded header value)",
        "file_globs": ENV_GLOBS,
        "check": _check_env_db_access_value,
    },
    {
        "id": "ENV_AUTH_API",
        "severity": "CRITICAL",
        "description": ".env contains AUTH_API with base64-encoded URL (jp-soccer C1 pattern)",
        "file_globs": ENV_GLOBS,
        "check": _check_env_auth_api,
    },
    {
        "id": "ENV_KNOWN_NPOINT_B64",
        "severity": "CRITICAL",
        "description": ".env contains known npoint.io C1 URL (base64-encoded)",
        "file_globs": ENV_GLOBS,
        "check": _check_env_known_npoint_b64,
    },
    {
        "id": "JS_NEW_FUNCTION_REQUIRE",
        "severity": "CRITICAL",
        "description": "new Function('require', ...) — RCE execution pattern",
        "file_globs": JS_GLOBS,
        "check": _check_js_new_function_require,
    },
    {
        "id": "JS_AUTH_BYPASS",
        "severity": "CRITICAL",
        "description": "const isMatch = true — authentication bypass",
        "file_globs": JS_GLOBS,
        "check": _check_js_auth_bypass,
    },
    {
        "id": "JS_GET_COOKIE",
        "severity": "CRITICAL",
        "description": "getCookie() function — npoint-challenge loader pattern",
        "file_globs": JS_GLOBS,
        "check": _check_js_get_cookie,
    },
    {
        "id": "JS_ERROR_HANDLER_EXEC",
        "severity": "HIGH",
        "description": "errorHandler() used as execution wrapper for fetched payload",
        "file_globs": JS_GLOBS,
        "check": _check_js_error_handler_exec,
    },
    {
        "id": "JS_ATOB_ENV",
        "severity": "HIGH",
        "description": "atob() used to decode environment variable — base64 C1 URL decoding",
        "file_globs": JS_GLOBS,
        "check": _check_js_atob_env,
    },
    {
        "id": "JS_SPREAD_ENV",
        "severity": "CRITICAL",
        "description": "{ ...process.env } — full environment variable exfiltration",
        "file_globs": JS_GLOBS,
        "check": _check_js_spread_env,
    },
    {
        "id": "JS_IP_CHECK_HEADER",
        "severity": "CRITICAL",
        "description": "x-app-request: ip-check header (jp-soccer C1 fingerprint)",
        "file_globs": JS_GLOBS,
        "check": _check_js_ip_check_header,
    },
    {
        "id": "JS_SECRET_HEADER",
        "severity": "CRITICAL",
        "description": "x-secret-header usage (npoint-challenge C1 fingerprint)",
        "file_globs": JS_GLOBS,
        "check": _check_js_secret_header,
    },
    {
        "id": "JS_BLOCKCHAIN_RCE",
        "severity": "CRITICAL",
        "description": "getMemo() + Function pattern (bet-poker)",
        "file_globs": JS_GLOBS,
        "check": _check_js_blockchain_rce,
    },
    {
        "id": "JS_STARTUP_CALL",
        "severity": "HIGH",
        "description": "Suspicious function called at module load (not inside route/export)",
        "file_globs": ["**/index.js", "**/server.js", "**/app.js"],
        "check": _check_js_startup_call,
    },
    {
        "id": "STRUCTURE_MIDDLEWARE_LOADER",
        "severity": "HIGH",
        "description": "errorHandler.js in middleware/ contains loader logic (npoint-challenge pattern)",
        "file_globs": ["**/middleware/errorHandler.js"],
        "check": _check_structure_middleware_loader,
    },
    {
        "id": "STRUCTURE_ENV_COMMITTED",
        "severity": "MEDIUM",
        "description": ".env file committed to repository (should be in .gitignore)",
        "file_globs": [".env"],
        "check": _check_structure_env_committed,
    },
    {
        "id": "DYNAMIC_B64_DECODER",
        "severity": "CRITICAL",
        "description": "Dynamic base64 decodes",
        "file_globs": ENV_GLOBS + JS_GLOBS + [".vscode/tasks.json", "package.json"],
        "check": _check_extra_b64_decoded,
    }
]

SEVERITY_SCORE = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 5}
KNOWN_B64_BONUS = 40
