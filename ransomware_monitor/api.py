import requests
import os
from dotenv import load_dotenv


BASE_URL="https://api-pro.ransomware.live/"

load_dotenv()
API_KEY = os.getenv("RANSOMWARELIVE_API_KEY")


def api_request(path: str, params: dict | None = None, timeout: int = 109) -> dict :
    
    """
    Send a GET request to ransomware.live PRO API and return JSON results
    """
    # Docker --env-file keeps spaces around the value, python-dotenv removes them
    key = (API_KEY or "").strip()
    if not key:
        raise ValueError(" API key missing. Set RANSOMWARELIVE_API_KEY env variable.")
    if not key.isprintable() or " " in key:
        # Checked before sending: requests would quote the key in its error message
        raise ValueError("API key contains spaces or control characters: check RANSOMWARELIVE_API_KEY in .env")

    url = BASE_URL.rstrip("/") + "/" + path.lstrip("/")

    headers = {"X-API-KEY": key}

    if params is None :
        params = {}

    try:
        resp = requests.get(url, params = params, headers = headers, timeout = timeout)
    except requests.RequestException as e:
        # Some requests errors quote the header value, so the key: never let them out as they are.
        # "from None" also keeps the original error out of the traceback.
        message = str(e).replace(key, "[REDACTED]")
        raise RuntimeError(f"API request failed ({type(e).__name__}): {message}") from None

    resp.raise_for_status()
    return resp.json()

def search_by_name(name: str, limit: int = 4) -> list[dict] :
    
    """
    Try several possible search endpoints and return a list of victim entries 
    """
    endpoints = [
            ("/victims/search", {"q": name, "limit": limit, "exact": True})
        ]
    last_exec = None
    for path, params in endpoints:
        try:
            data = api_request(path, params=params)

            if isinstance(data, dict):
                if "results" in data and isinstance(data["results"], list):
                    data = data["results"]
                else:
                    for k in ("victims", "data", "items"):
                        if k in data and isinstance(data[k], list):
                            data = data[k]
                            break
                    else:
                        data = []

            elif not isinstance(data, list):
                data = []


            return data[:limit]
            
        except requests.HTTPError as e:
            last_exec = e
            continue
    raise RuntimeError(f"Search failed for '{name}'. Last error: {last_exec}")
    
