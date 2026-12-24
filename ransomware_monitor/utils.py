from datetime import datetime, timedelta, timezone

from ransomware_monitor.api import search_by_name

LAST_CHECK_FILE = "last_checked.json"


def extract_date(item: dict) -> str | None:
    """
    Returns the date string from the item using known common fields.
    """
    for key in ("date", "discovered", "discovery_date", "published"):
        if key in item:
            return item[key]
    return None


def parse_date(date_str: str | None) -> datetime:
    """
    Try multiple formats. Fallback returns minimal date.
    """
    if not date_str:
        return datetime.min

    formats = [
        "%Y-%m-%d",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y/%m/%d",
    ]

    try:
        parsed = datetime.fromisoformat(date_str)
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
        return parsed
    except ValueError:
        pass

    for fmt in formats:
        try:
            return datetime.strptime(date_str, fmt)
        except ValueError:
            continue

    # Unknown format: treated as very old, so it never triggers an alert
    return datetime.min


def get_recent_attacks(name: str, limit: int = 50) -> list[dict]:
    """
    Returns the N most recent attacks for a company.
    """
    results = search_by_name(name, limit=50)
    results_sorted = sorted(results, key=lambda x: parse_date(extract_date(x)), reverse=True)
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


def save_last_checked(path: str = LAST_CHECK_FILE, ts: datetime | None = None):
    """
    Save the last checked timestamp to a file.
    """
    if ts is None:
        ts = datetime.now()
    with open(path, "w", encoding="utf-8") as f:
        f.write(ts.isoformat())
