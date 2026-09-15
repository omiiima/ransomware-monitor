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
    if API_KEY is None:
        raise ValueError(" API key missing. Set RANSOMWARELIVE_API_KEY env variable.")

    url = BASE_URL.rstrip("/") + "/" + path.lstrip("/")

    headers = {"X-API-KEY": API_KEY}

    if params is None :
        params = {}

    resp = requests.get(url, params = params, headers = headers, timeout = timeout)

    if resp.status_code in (401, 403) and API_KEY:
        params_with_key = dict(params)
        params_with_key["api_key"] = API_KEY
        resp = requests.get(url, params=params_with_key, timeout=timeout)

    resp.raise_for_status()
    return resp.json()

def search_by_name(name: str, limit: int = 4) -> list[dict] :
    
    """
    Try several possible search endpoints and return a list of victim entries 
    """
    endpoints = [
            ("/victims", {"q": name, "limit": limit, "exact": True}),
            ("/victims/search", {"q": name, "limit": limit, "exact": True}),
            ("/victims/recent", {"q": name, "limit": limit, "exact": True}),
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
    
