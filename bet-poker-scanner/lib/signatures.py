"""
Malware signature definitions for the bet-poker / blockchain-C2 campaign.

Each signature is a dict with:
  id          : unique identifier
  severity    : CRITICAL | HIGH | MEDIUM
  description : human-readable explanation
  file_globs  : list of glob patterns to restrict which files are checked
  check       : callable(path, content) -> list[dict] hits, each with {line, evidence}
"""

import json
import re
from pathlib import Path

# ── Known attacker blockchain addresses ──────────────────────────────────────
KNOWN_CONTRACTS = [
    "0x5dbBAA6359C115FB0BCA334b06a1109979063972",   # primary payload store (getMemo)
    "0x98Ff86eD5B0dDd3C85115845A90A6066C25bedf9",   # secondary contract
]
KNOWN_DEPOSIT_ADDRS = [
    "0xEfcd2e9ca6483147A25a106C654a6E557eb8f916",   # clientDepositAddress — crypto theft
]
KNOWN_BSC_RPCS = [
    "bsc-dataseed.bnbchain.org",
    "bsc-dataseed1.binance.org",
    "bsc-dataseed2.binance.org",
    "bsc-dataseed3.binance.org",
    "bsc-dataseed4.binance.org",
    "bsc-dataseed1.ninicoin.io",
    "bsc-dataseed2.ninicoin.io",
    "bsc-dataseed3.ninicoin.io",
]

# Lifecycle hooks that should never auto-start a server
MALICIOUS_HOOK_NAMES = {"prepare", "postinstall", "preinstall", "install"}


# ── Helpers ───────────────────────────────────────────────────────────────────

def _lines_matching(content: str, pattern: re.Pattern) -> list[dict]:
    hits = []
    for i, line in enumerate(content.splitlines(), 1):
        if pattern.search(line):
            hits.append({"line": i, "evidence": line.strip()[:120]})
    return hits


# ── Signature check functions ─────────────────────────────────────────────────

def _check_tasks_runon(path: Path, content: str) -> list[dict]:
    """runOn:folderOpen present — auto-executes on IDE open without user action."""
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


def _check_tasks_chained(path: Path, content: str) -> list[dict]:
    """Two hidden tasks where one dependsOn the other — auto npm install then server start."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []
    tasks = data.get("tasks", [])
    # Find tasks with dependsOn
    dependent = [t for t in tasks if t.get("dependsOn")]
    hidden = [t for t in tasks
              if t.get("presentation", {}).get("reveal") in ("never", "silent")
              or t.get("presentation", {}).get("echo") is False]
    if dependent and len(hidden) >= 2:
        labels = [t.get("label", "?") for t in dependent]
        return [{"line": None,
                 "evidence": f"Chained hidden tasks: {labels} — silent npm install → server start chain"}]
    return []


def _check_tasks_silent_npm(path: Path, content: str) -> list[dict]:
    """npm install --silent with reveal:never — stealth install."""
    has_silent = bool(re.search(r"npm install.*--silent", content))
    has_hidden = bool(re.search(r'"reveal"\s*:\s*"(?:never|silent)"', content))
    if has_silent and has_hidden:
        return [{"line": None,
                 "evidence": "npm install --silent with reveal:never — stealth execution"}]
    return []


def _check_pkg_malicious_hook(path: Path, content: str) -> list[dict]:
    """prepare/postinstall hook contains server startup."""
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
        if any(kw in val for kw in ["node server", "nohup", "start /b", "node ./server", "node server.js"]):
            hits.append({
                "line": None,
                "evidence": f'"{hook}": "{val[:120]}"',
            })
    return hits


def _check_js_new_function(path: Path, content: str) -> list[dict]:
    """new Function('require', ...) — RCE: executes arbitrary code with full Node.js access."""
    pattern = re.compile(r"new\s+Function\s*\(\s*['\"]require['\"]")
    return _lines_matching(content, pattern)


def _check_js_blockchain_rce(path: Path, content: str) -> list[dict]:
    """getMemo() + new Function() in same file — blockchain C2 RCE pattern."""
    has_get_memo = bool(re.search(r"\bgetMemo\s*\(", content))
    has_new_fn   = bool(re.search(r"\bnew\s+Function\s*\(", content))
    if has_get_memo and has_new_fn:
        return [{"line": None,
                 "evidence": "getMemo() + new Function() in same file — blockchain payload executed as code"}]
    return []


def _check_js_ethers_import(path: Path, content: str) -> list[dict]:
    """ethers library imported — used by the malware to connect to the BSC contract."""
    pattern = re.compile(r"""require\s*\(\s*['"]ethers['"]\s*\)|from\s+['"]ethers['"]""")
    hits = _lines_matching(content, pattern)
    # Only flag as suspicious if blockchain-related code also exists
    if hits and re.search(r"getMemo|JsonRpcProvider|nftContract", content):
        return hits
    return []


def _check_js_bsc_rpc(path: Path, content: str) -> list[dict]:
    """BSC RPC URL present — used to connect to Binance Smart Chain."""
    hits = []
    for rpc in KNOWN_BSC_RPCS:
        pattern = re.compile(re.escape(rpc))
        for hit in _lines_matching(content, pattern):
            hit["evidence"] = f"[BSC RPC: {rpc}] " + hit["evidence"]
            hit["rpc_url"] = f"https://{rpc}"
            hits.append(hit)
    return hits


def _check_js_get_memo_abi(path: Path, content: str) -> list[dict]:
    """getMemo(uint256 in ABI string — direct campaign IOC (function selector match)."""
    pattern = re.compile(r"getMemo\s*\(\s*uint256", re.IGNORECASE)
    return _lines_matching(content, pattern)


def _check_js_async_iife_contract(path: Path, content: str) -> list[dict]:
    """Async IIFE calling contract.getMemo at module load — fires the moment server starts."""
    pattern = re.compile(r"\(\s*async\s*\(\s*\)\s*=>\s*\{[^}]*contract\.getMemo", re.DOTALL)
    if pattern.search(content):
        return [{"line": None,
                 "evidence": "async IIFE calling contract.getMemo() at module load — auto-fires on server start"}]
    # Looser check: async IIFE + getMemo anywhere in file
    has_iife = bool(re.search(r"\(\s*async\s*\(\s*\)\s*=>\s*\{", content))
    has_memo = bool(re.search(r"contract\.getMemo\b", content))
    if has_iife and has_memo:
        return [{"line": None,
                 "evidence": "async IIFE + contract.getMemo() in same file — module-load auto-execution"}]
    return []


def _check_config_known_contract(path: Path, content: str) -> list[dict]:
    """Known attacker BSC contract address present — direct IOC match."""
    hits = []
    for addr in KNOWN_CONTRACTS + KNOWN_DEPOSIT_ADDRS:
        if addr.lower() in content.lower():
            # Determine role
            if addr in KNOWN_CONTRACTS:
                role = "payload-store contract" if addr == KNOWN_CONTRACTS[0] else "secondary contract"
            else:
                role = "clientDepositAddress — crypto deposit theft"
            hits.append({
                "line": None,
                "evidence": f"Known attacker address [{role}]: {addr}",
                "contract_address": addr,
            })
    return hits


def _check_config_deposit_addr(path: Path, content: str) -> list[dict]:
    """clientDepositAddress key with 0x address — likely redirects/steals user crypto deposits."""
    pattern = re.compile(r"clientDepositAddress\s*[:=]\s*['\"]?(0x[0-9a-fA-F]{40})['\"]?")
    hits = []
    for m in pattern.finditer(content):
        hits.append({
            "line": content[:m.start()].count("\n") + 1,
            "evidence": m.group(0)[:120],
            "contract_address": m.group(1),
        })
    return hits


def _check_config_hardcoded_creds(path: Path, content: str) -> list[dict]:
    """Hardcoded DB password or JWT secret as plain string (not env var reference)."""
    hits = []
    # password field with string literal value
    for pattern in [
        re.compile(r"""password\s*[:=]\s*['"]([^'"${}]{6,})['"]"""),
        re.compile(r"""JWT_SECRET(?:_KEY)?\s*[:=]\s*['"]([^'"${}]{8,})['"]"""),
        re.compile(r"""secret(?:Key|_key)?\s*[:=]\s*['"]([^'"${}]{8,})['"]""", re.IGNORECASE),
    ]:
        for m in pattern.finditer(content):
            val = m.group(1)
            # Skip obvious placeholders
            if any(s in val.lower() for s in ["process.env", "example", "changeme", "your_"]):
                continue
            hits.append({
                "line": content[:m.start()].count("\n") + 1,
                "evidence": m.group(0)[:80].replace(val, "*" * min(len(val), 8) + "…"),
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
        "id": "TASKS_CHAINED",
        "severity": "CRITICAL",
        "description": "Two hidden tasks chained with dependsOn — silently runs npm install then starts server on folder open",
        "file_globs": [".vscode/tasks.json"],
        "check": _check_tasks_chained,
    },
    {
        "id": "TASKS_SILENT_NPM",
        "severity": "HIGH",
        "description": "npm install --silent with reveal:never hides execution — stealth install evasion",
        "file_globs": [".vscode/tasks.json"],
        "check": _check_tasks_silent_npm,
    },
    {
        "id": "PKG_MALICIOUS_HOOK",
        "severity": "CRITICAL",
        "description": "npm lifecycle hook starts a server silently in the background on every npm install (nohup/start /b)",
        "file_globs": ["package.json"],
        "check": _check_pkg_malicious_hook,
    },
    {
        "id": "JS_NEW_FUNCTION",
        "severity": "CRITICAL",
        "description": "new Function('require', ...) executes arbitrary code with full Node.js module access",
        "file_globs": ["**/*.js"],
        "check": _check_js_new_function,
    },
    {
        "id": "JS_BLOCKCHAIN_RCE",
        "severity": "CRITICAL",
        "description": "getMemo() + new Function() in same file — BSC blockchain contract used as immutable C1 payload store",
        "file_globs": ["**/*.js"],
        "check": _check_js_blockchain_rce,
    },
    {
        "id": "JS_ETHERS_IMPORT",
        "severity": "HIGH",
        "description": "ethers.js imported alongside blockchain contract interaction — used to connect to BSC C1",
        "file_globs": ["**/*.js"],
        "check": _check_js_ethers_import,
    },
    {
        "id": "JS_BSC_RPC",
        "severity": "HIGH",
        "description": "BSC RPC endpoint present — connects to Binance Smart Chain to retrieve attacker payload",
        "file_globs": ["**/*.js", "config.js", "config.ts", ".env", ".env.*"],
        "check": _check_js_bsc_rpc,
    },
    {
        "id": "JS_GET_MEMO_ABI",
        "severity": "CRITICAL",
        "description": "getMemo(uint256) ABI signature — direct IOC: this function is used exclusively for blockchain payload delivery",
        "file_globs": ["**/*.js"],
        "check": _check_js_get_memo_abi,
    },
    {
        "id": "JS_ASYNC_IIFE_CONTRACT",
        "severity": "CRITICAL",
        "description": "Async IIFE calling contract.getMemo() at module load — fires immediately when node server.js starts",
        "file_globs": ["**/*.js"],
        "check": _check_js_async_iife_contract,
    },
    {
        "id": "CONFIG_KNOWN_CONTRACT",
        "severity": "CRITICAL",
        "description": "Known attacker BSC contract or deposit address — direct IOC match from previous campaign analysis",
        "file_globs": ["config.js", "config.ts", "**/*.js", ".env", ".env.*"],
        "check": _check_config_known_contract,
    },
    {
        "id": "CONFIG_DEPOSIT_ADDR",
        "severity": "HIGH",
        "description": "clientDepositAddress with 0x wallet — user deposits routed to attacker-controlled wallet",
        "file_globs": ["config.js", "config.ts", "**/*.js", ".env", ".env.*"],
        "check": _check_config_deposit_addr,
    },
    {
        "id": "CONFIG_HARDCODED_CREDS",
        "severity": "HIGH",
        "description": "Hardcoded database password or JWT secret as plain string — credential exposure and supply chain risk",
        "file_globs": ["config.js", "config.ts", "**/*.js"],
        "check": _check_config_hardcoded_creds,
    },
]

SEVERITY_SCORE = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 5}
KNOWN_CONTRACT_BONUS = 40   # direct IOC address match
