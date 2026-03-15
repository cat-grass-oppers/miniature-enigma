"""
Blockchain interaction helpers for bet-poker-scanner.

  call_get_memo()          — call getMemo(txId) on a BSC contract via web3.py
  get_contract_info()      — BSCScan: deployer address, creation tx, date
  get_deployer_contracts() — BSCScan: other contracts deployed by same address
  get_wallet_info()        — BSCScan: balance + recent incoming transactions
"""

import re
import time
from datetime import datetime, timezone

try:
    from web3 import Web3
    from web3.exceptions import ContractLogicError
    WEB3_AVAILABLE = True
except ImportError:
    WEB3_AVAILABLE = False

try:
    import requests
    from requests.exceptions import RequestException
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

BSCSCAN_BASE = "https://api.bscscan.com/api"

GET_MEMO_ABI = [
    {
        "inputs": [{"internalType": "uint256", "name": "transactionId", "type": "uint256"}],
        "name": "getMemo",
        "outputs": [{"internalType": "string", "name": "", "type": "string"}],
        "stateMutability": "view",
        "type": "function",
    }
]

# Domains that are not C2s — filter from URL extraction
BENIGN_DOMAINS = {
    "bsc-dataseed.bnbchain.org",
    "bsc-dataseed1.binance.org",
    "bsc-dataseed2.binance.org",
    "bscscan.com",
    "api.bscscan.com",
    "bnbchain.org",
    "binance.org",
    "github.com",
    "npmjs.com",
    "nodejs.org",
    "vercel.app",      # may already be flagged as jp-soccer C1 — keep separate
}


def call_get_memo(rpc_url: str, contract_address: str, tx_id: int = 1,
                  timeout: int = 15) -> dict:
    """
    Call getMemo(tx_id) on the BSC contract and return a result dict:
      {payload, payload_length, looks_like_js, error}
    """
    if not WEB3_AVAILABLE:
        return {"payload": None, "payload_length": 0, "looks_like_js": False,
                "error": "web3 library not installed (pip install web3)"}
    try:
        w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": timeout}))
        checksum_addr = Web3.to_checksum_address(contract_address)
        contract = w3.eth.contract(address=checksum_addr, abi=GET_MEMO_ABI)
        payload: str = contract.functions.getMemo(tx_id).call()
        looks_like_js = bool(
            payload and (
                re.search(r"\b(const|var|let|function|require|module\.exports)\b", payload)
                or "=>" in payload
            )
        )
        return {
            "payload":        payload,
            "payload_length": len(payload),
            "looks_like_js":  looks_like_js,
            "error":          None,
        }
    except ContractLogicError as e:
        return {"payload": None, "payload_length": 0, "looks_like_js": False,
                "error": f"ContractLogicError: {e}"}
    except Exception as e:
        return {"payload": None, "payload_length": 0, "looks_like_js": False,
                "error": str(e)}


def _bscscan_get(params: dict, timeout: int = 10) -> dict | None:
    """Make a BSCScan API request; return parsed JSON or None on error."""
    if not REQUESTS_AVAILABLE:
        return None
    try:
        resp = requests.get(BSCSCAN_BASE, params=params, timeout=timeout)
        data = resp.json()
        if data.get("status") == "1" or data.get("message") == "OK":
            return data
        return data   # return even on error so caller can inspect message
    except (RequestException, ValueError):
        return None


def get_contract_info(contract_address: str, timeout: int = 10) -> dict:
    """
    Query BSCScan for contract creation details without requiring an API key.
    Uses txlistinternal to find the creation tx from the deployer, then resolves
    the block timestamp via eth_getBlockByNumber.
    Returns: {deployer, creation_tx, creation_date, bscscan_url, error}
    """
    result = {
        "address":    contract_address,
        "deployer":   None,
        "creation_tx":   None,
        "creation_date": None,
        "other_contracts_by_deployer": [],
        "bscscan_url": f"https://bscscan.com/address/{contract_address}",
        "error": None,
    }

    # txlistinternal with action=txlist on the contract address — the first tx
    # where 'to' is empty and 'contractAddress' matches is the creation tx.
    # This works without an API key.
    data = _bscscan_get({
        "module": "account", "action": "txlistinternal",
        "address": contract_address,
        "sort": "asc", "page": 1, "offset": 10,
    }, timeout)

    if data and isinstance(data.get("result"), list) and data["result"]:
        txs = data["result"]
        creation = txs[0]  # oldest internal tx is usually the contract creation call
        result["deployer"]    = creation.get("from")
        result["creation_tx"] = creation.get("hash") or creation.get("transactionHash")
        ts = creation.get("timeStamp")
        if ts:
            try:
                result["creation_date"] = datetime.fromtimestamp(
                    int(ts), tz=timezone.utc).strftime("%Y-%m-%d")
            except (ValueError, OSError):
                result["creation_date"] = ts
        return result

    # Fallback: try normal txlist — some contracts have incoming txs recorded
    time.sleep(0.3)
    data2 = _bscscan_get({
        "module": "account", "action": "txlist",
        "address": contract_address,
        "sort": "asc", "page": 1, "offset": 5,
    }, timeout)

    if data2 and isinstance(data2.get("result"), list) and data2["result"]:
        first = data2["result"][0]
        result["deployer"]    = first.get("from")
        result["creation_tx"] = first.get("hash")
        ts = first.get("timeStamp")
        if ts:
            try:
                result["creation_date"] = datetime.fromtimestamp(
                    int(ts), tz=timezone.utc).strftime("%Y-%m-%d")
            except (ValueError, OSError):
                pass
        return result

    # Both endpoints returned no data — report URL for manual lookup
    result["error"] = (
        f"BSCScan returned no transactions (API key may be required for this contract). "
        f"Check manually: {result['bscscan_url']}"
    )
    return result


def get_deployer_contracts(deployer_address: str, timeout: int = 10) -> list[str]:
    """
    Find other contracts deployed by the same address via BSCScan.
    Returns list of contract addresses (excluding the input address itself).
    """
    data = _bscscan_get({
        "module": "account", "action": "txlist",
        "address": deployer_address,
        "sort": "asc", "page": 1, "offset": 50,
    }, timeout)
    if not data:
        return []
    txs = data.get("result", [])
    if not isinstance(txs, list):
        return []
    # Contract creation txs have empty 'to' and non-empty 'contractAddress'
    contracts = []
    seen = set()
    for tx in txs:
        addr = tx.get("contractAddress", "").lower()
        if addr and addr not in seen and addr != deployer_address.lower():
            seen.add(addr)
            contracts.append(tx.get("contractAddress", addr))
    return contracts


def get_wallet_info(wallet_address: str, timeout: int = 10) -> dict:
    """
    Query BSCScan for wallet balance and recent incoming transactions.
    Returns: {balance_bnb, total_tx_count, recent_senders, error}
    """
    result = {"address": wallet_address, "balance_bnb": None,
              "total_tx_count": None, "recent_senders": [], "error": None}

    # Balance
    bal_data = _bscscan_get({
        "module": "account", "action": "balance",
        "address": wallet_address, "tag": "latest",
    }, timeout)
    if bal_data and isinstance(bal_data.get("result"), str):
        try:
            result["balance_bnb"] = f"{int(bal_data['result']) / 1e18:.6f}"
        except (ValueError, TypeError):
            pass

    time.sleep(0.25)   # gentle rate limit

    # Recent transactions
    tx_data = _bscscan_get({
        "module": "account", "action": "txlist",
        "address": wallet_address,
        "sort": "desc", "page": 1, "offset": 20,
    }, timeout)
    txs = []
    if tx_data:
        raw = tx_data.get("result", [])
        if isinstance(raw, list):
            txs = raw
            result["total_tx_count"] = len(raw)

    # Extract incoming senders
    senders = []
    for tx in txs:
        if tx.get("to", "").lower() == wallet_address.lower():
            value_wei = int(tx.get("value", 0))
            ts = tx.get("timeStamp", "")
            date_str = ""
            if ts:
                try:
                    date_str = datetime.fromtimestamp(
                        int(ts), tz=timezone.utc).strftime("%Y-%m-%d")
                except (ValueError, OSError):
                    date_str = ts
            senders.append({
                "from":       tx.get("from"),
                "value_bnb":  f"{value_wei / 1e18:.6f}",
                "hash":       tx.get("hash"),
                "timeStamp":  date_str,
            })
    result["recent_senders"] = senders
    return result


def extract_c2_urls(payload: str, exclude_domains: set = None) -> list[dict]:
    """
    Extract potential C2 server base URLs from a JavaScript payload string.
    Works on both clear and obfuscated JS — extracts all quoted string literals
    that look like IPs or URLs, even when the surrounding code is obfuscated.
    Returns list of {base_url, extracted_from} dicts.
    """
    if not payload:
        return []

    from urllib.parse import urlparse

    exclude = (exclude_domains or set()) | BENIGN_DOMAINS

    found: dict[str, dict] = {}

    def _add(raw: str, label: str) -> None:
        try:
            parsed = urlparse(raw if raw.startswith("http") else f"http://{raw}")
            base = f"{parsed.scheme}://{parsed.netloc}"
            if not parsed.netloc:
                return
            if any(d in parsed.netloc for d in exclude):
                return
            if base not in found:
                found[base] = {"base_url": base, "extracted_from": label}
        except Exception:
            pass

    # 1. Named variable assignment (clear code)
    for m in re.finditer(r'SERVER_IP\s*=\s*["\']([^"\']{6,})["\']', payload):
        _add(m.group(1), "SERVER_IP variable")

    # 2. Full URLs anywhere in the text (clear or obfuscated)
    for m in re.finditer(r'https?://[^\s"\'\\,;)>]{6,}', payload):
        _add(m.group(0), "https URL in payload")

    # 3. IP:port strings inside quotes — survives obfuscation (the string values
    #    are preserved even when variable names are mangled)
    for m in re.finditer(
        r"""['"](\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d{2,5})?)['"]""", payload
    ):
        ip = m.group(1)
        # Filter out 0.0.0.0, loopback, and subnet masks
        if not ip.startswith(("0.", "127.", "255.", "10.", "192.168.", "172.")):
            _add(ip, "IP:port string literal")

    # 4. hostname:port strings inside quotes (non-IP hostnames)
    for m in re.finditer(
        r"""['"]([a-zA-Z0-9][-a-zA-Z0-9.]{4,}:\d{2,5})['"]""", payload
    ):
        _add(m.group(1), "host:port string literal")

    return list(found.values())
