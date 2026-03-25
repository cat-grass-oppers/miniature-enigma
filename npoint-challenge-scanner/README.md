# npoint-challenge-scanner

Detects the **npoint-challenge** malware family — a developer-targeted supply chain
attack delivered via fake job interview coding assessments. This family uses npoint.io
(or similar free JSON hosting) as C1 and Cloudzy/FranTech as C2, deploying a 2.8MB
full RAT with anti-sandbox protections.

Also detects **jp-soccer** and **bet-poker** family signatures via shared patterns
(`new Function("require")`, `const isMatch = true`, `prepare` hooks, etc.).

## Quick start

```bash
# Scan a suspect repo
python3 scan.py /path/to/suspect/repo

# Scan with verbose output
python3 scan.py /path/to/suspect/repo --verbose

# Probe a known C1 (check if still live)
python3 discover_c1.py --c1-url https://api.npoint.io/31bccfbf4ee2732207a4

# Probe with auth header (npoint-challenge variant)
python3 discover_c1.py --c1-url https://api.npoint.io/31bccfbf4ee2732207a4 \
    --header-name x-secret-header --header-value secret

# Probe C1 from scan results + save payload
python3 discover_c1.py results/scan-*.json --save-payload --trace

# JSON output for piping to other tools
python3 scan.py /path/to/suspect/repo --json
```

## Dependencies

```bash
pip3 install requests
```

## Signatures detected (21)

### Critical
| Signature | Description |
|---|---|
| `TASKS_RUNON` | `.vscode/tasks.json` with `runOn:folderOpen` — zero-click execution |
| `TASKS_CURL_NODE` | tasks.json pipes curl/wget to node/bash |
| `PKG_MALICIOUS_HOOK` | Malicious prepare/preinstall/postinstall hook |
| `ENV_DB_API_KEY` | Base64-encoded C1 URL in DB_API_KEY (npoint-challenge pattern) |
| `ENV_AUTH_API` | Base64-encoded C1 URL in AUTH_API (jp-soccer pattern) |
| `ENV_KNOWN_NPOINT_B64` | Known npoint.io C1 URL (base64) |
| `JS_NEW_FUNCTION_REQUIRE` | `new Function("require", ...)` — RCE pattern |
| `JS_AUTH_BYPASS` | `const isMatch = true` — authentication bypass |
| `JS_GET_COOKIE` | `getCookie()` loader function (npoint-challenge) |
| `JS_SPREAD_ENV` | `{ ...process.env }` — full env exfiltration |
| `JS_IP_CHECK_HEADER` | `x-app-request: ip-check` (jp-soccer C1) |
| `JS_SECRET_HEADER` | `x-secret-header` (npoint-challenge C1) |
| `JS_BLOCKCHAIN_RCE` | `getMemo()` + Function pattern (bet-poker) |
| `KNOWN_C1_URL` | Known malicious C1 URL in base64 |
| `B64_DECODED_URL` | Base64 env var decodes to a URL |

### High
| Signature | Description |
|---|---|
| `TASKS_SILENT_NPM` | Silent npm install in tasks.json |
| `ENV_DB_ACCESS_KEY` | Base64-encoded header name |
| `ENV_DB_ACCESS_VALUE` | Base64-encoded header value |
| `JS_ERROR_HANDLER_EXEC` | errorHandler() execution wrapper |
| `JS_ATOB_ENV` | atob() on process.env values |
| `JS_STARTUP_CALL` | Suspicious function call at module load |
| `STRUCTURE_MIDDLEWARE_LOADER` | Loader logic in middleware/errorHandler.js |

### Medium
| Signature | Description |
|---|---|
| `STRUCTURE_ENV_COMMITTED` | .env file committed to repository |

## Family detection

The scanner identifies which malware family a repo belongs to:

| Family | Key indicators |
|---|---|
| **npoint-challenge** | `DB_API_KEY` env var, `getCookie()`, `x-secret-header`, npoint.io URL |
| **jp-soccer** | `AUTH_API` env var, `x-app-request: ip-check`, `{ ...process.env }` |
| **bet-poker** | `getMemo()`, blockchain contract calls, `ethers` imports |
| **unknown-contagious-interview** | `new Function("require")` + `isMatch = true` but no family-specific markers |

## Output format

Results are saved as JSON in `results/`:

```json
{
  "scanner": "npoint-challenge-scanner",
  "version": "1.0.0",
  "scan_time": "2026-03-25T...",
  "repo_path": "/path/to/repo",
  "repo_name": "suspect-repo",
  "hits": [
    {
      "signature": "JS_NEW_FUNCTION_REQUIRE",
      "severity": "CRITICAL",
      "description": "new Function('require', ...) — RCE execution pattern",
      "file": "backend/src/middleware/errorHandler.js",
      "line": 42,
      "match": "new Function(\"require\", payload)"
    }
  ],
  "summary": {
    "files_scanned": 47,
    "total_hits": 8,
    "severity_counts": {"CRITICAL": 5, "HIGH": 2, "MEDIUM": 1}
  },
  "verdict": {
    "confidence": "HIGH",
    "confidence_pct": 95,
    "is_malicious": true,
    "family": ["npoint-challenge"]
  }
}
```

## Known infrastructure

### C1 servers
| URL | Family | Status |
|---|---|---|
| `api.npoint.io/31bccfbf4ee2732207a4` | npoint-challenge | **LIVE** (2026-03-25) |
| `ip-check-notification-rkb.vercel.app` | jp-soccer | DOWN |
| `ipcheck-six.vercel.app` | jp-soccer | Active |
| `ip-check-pc.vercel.app` | jp-soccer | Active |

### C2 servers
| IP:Port | Family | Hosting |
|---|---|---|
| `144.172.101.96:8087` | npoint-challenge | Cloudzy/FranTech |
| `88.99.212.230:1224` | jp-soccer | Hetzner |
| `104.192.42.117:3000` | jp-soccer | Unknown |
| `174.138.188.80:3000` | jp-soccer | Unknown |
| `163.245.194.216:3000` | bet-poker | Unknown |

## Attribution

This scanner was developed during incident response by a confirmed victim of both
the jp-soccer (Campaign 1) and npoint-challenge (Campaign 2) campaigns. The underlying
attack is attributed to DPRK / Lazarus Group as part of the "Contagious Interview"
operation, documented by Microsoft, GitLab, ESET, CrowdStrike, and Bitdefender.

See the parent repository README for full campaign documentation, variant catalogue,
and social engineering analysis.