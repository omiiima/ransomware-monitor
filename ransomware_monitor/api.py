import os

import requests
from dotenv import load_dotenv

BASE_URL = "https://api-pro.ransomware.live/"

load_dotenv()
API_KEY = os.getenv("RANSOMWARELIVE_API_KEY")


def api_request(path: str, params: dict | None = None, timeout: int = 109) -> dict:
    """
    Send a GET request to ransomware.live PRO API and return JSON results
    """
    # Docker --env-file keeps spaces around the value, python-dotenv removes them
    key = (API_KEY or "").strip()
    if not key:
        raise ValueError("API key missing. Set RANSOMWARELIVE_API_KEY env variable.")
    if not key.isprintable() or " " in key:
        # Checked before sending: requests would quote the key in its error message
        raise ValueError("API key contains spaces or control characters: check RANSOMWARELIVE_API_KEY in .env")

    url = BASE_URL.rstrip("/") + "/" + path.lstrip("/")
    headers = {"X-API-KEY": key}
    if params is None:
        params = {}

    try:
        resp = requests.get(url, params=params, headers=headers, timeout=timeout)
    except requests.RequestException as e:
        # Some requests errors quote the header value, so the key: never let them out as they are.
        # "from None" also keeps the original error out of the traceback.
        message = str(e).replace(key, "[REDACTED]")
        raise RuntimeError(f"API request failed ({type(e).__name__}): {message}") from None

    resp.raise_for_status()
    return resp.json()


def search_by_name(name: str, limit: int = 4) -> list[dict]:
    """
    Search victims by name on /victims/search and return a list of victim entries.
    The API matches substrings: 'free' also returns 'FreeComp' (filtered later by report.skip_reason).
    """
    try:
        data = api_request("/victims/search", params={"q": name, "limit": limit, "exact": True})
    except requests.HTTPError as e:
        raise RuntimeError(f"Search failed for '{name}': {e}") from None

    if isinstance(data, dict):
        for field in ("results", "victims", "data", "items"):
            if isinstance(data.get(field), list):
                data = data[field]
                break
        else:
            data = []
    elif not isinstance(data, list):
        data = []

    return data[:limit]
