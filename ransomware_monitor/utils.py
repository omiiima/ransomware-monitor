
from datetime import datetime, timedelta, timezone
from ransomware_monitor.api import search_by_name


LAST_CHECK_FILE = "last_checked.json"

def extract_date(item : dict) -> str:
    """
    Returns the date string from the item using known common fields.
    """
    for key in ("date", "discovered", "discovery_date", "published"):
        if key in item:
            return item[key]
    return

def parse_date(date_str : str) -> datetime :
    """
    Try multiple formats. Fallback returns minimal date.
    """
    if not date_str:
        return datetime.min

    formats = [
        "%Y-%m-%d",               # just date
        "%Y-%m-%dT%H:%M:%S",      # ISO without microseconds
        "%Y-%m-%d %H:%M:%S",      # datetime without microseconds
        "%Y-%m-%d %H:%M:%S.%f",   # datetime with microseconds
        "%Y/%m/%d"                # alternative date format
    ]

    try :
        fmt = datetime.fromisoformat(date_str)
        if fmt.tzinfo is not None:
            fmt = fmt.astimezone(timezone.utc).replace(tzinfo=None)
        return fmt
    except ValueError:
        pass

    for fmt in formats:
        try:
            return datetime.strptime(date_str, fmt)
        except ValueError:
            continue

    # fallback
    return datetime.min

def get_recent_attacks(name: str, limit: int = 50) -> list[dict]:
    """
    Returns the N most recent attacks for a company.
    """
    results = search_by_name(name, limit=50)

    # Sort by parsed date
    results_sorted = sorted(
        results,
        key=lambda x: parse_date(extract_date(x)),
        reverse=True
    )

    return results_sorted[:limit]

def save_attacks_to_txt(attacks: list[dict], out_file: str):
    """
    Writes attacks to a TXT file with clean formatting.
    """
    with open(out_file, "w", encoding="utf-8") as f:
        for item in attacks:
            name = item.get("victim") or item.get("post_title") or item.get("name", "Unknown")
            group = item.get("group") or item.get("group_name") or item.get("ransomware_group", "Unknown")
            date = extract_date(item)
            url = item.get("url") or item.get("post_url") or item.get("leaksite", "")
            description = item.get("description", "No description available")

            f.write("====================================\n")
            f.write(f"Victim: {name}\n")
            f.write(f"Group: {group}\n")
            f.write(f"Date: {date}\n")
            f.write(f"Leaksite: {url}\n")
            f.write(f"Description: {description}\n\n")

    print(f"[OK] Saved {len(attacks)} attacks to '{out_file}'")

def load_last_checked(path: str = LAST_CHECK_FILE) -> datetime:
    """
    Load the last checked timestamp from a file.
    If the file is missing or invalid, default to yesterday.
    """
    try:
        with open(path, "r", encoding="utf-8") as f:
            ts = f.read().strip()
            if ts:
                return datetime.fromisoformat(ts)
    except Exception:
        pass

    return datetime.now() - timedelta(days=1)


def save_last_checked(path: str = LAST_CHECK_FILE, ts: datetime = None):
    """
    Save the last checked timestamp to a file.
    """
    if ts is None:
        ts = datetime.now()
    with open(path, "w", encoding="utf-8") as f:
        f.write(ts.isoformat())