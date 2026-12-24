import re
from urllib.parse import urlsplit
from utils import extract_date


def _one_line(text) -> str:
    """Collapse any text to a single line (no header injection in the subject)."""
    return " ".join(str(text).split())


def _host(value: str) -> str:
    """Return the host name of a URL or a bare domain, in lower case."""
    value = (value or "").strip().lower()
    if not value:
        return ""
    if "://" not in value:
        value = "//" + value
    return urlsplit(value).hostname or ""


def defang(text) -> str:
    """
    Make links from the leak site non-clickable:
    http://evil.example/x -> hxxp://evil[.]example/x
    www.evil.example      -> www[.]evil[.]example
    203.0.113.5           -> 203[.]0[.]113[.]5
    """
    def replace(match):
        return f"hxxp{match.group(1)}://" + match.group(2).replace(".", "[.]")

    def dots(match):
        return match.group(0).replace(".", "[.]")

    text = re.sub(r"(?i)\bhttp(s?)://([^\s/]+)", replace, str(text))
    # Bare domains (mail clients make them clickable) and IPv4 addresses
    text = re.sub(r"(?i)\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", dots, text)
    return re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", dots, text)


def _domain_matches(company: dict, item: dict) -> bool:
    """True when the victim's website is the company's domain or one of its subdomains."""
    domain = _host(company.get("domain", ""))
    victim_host = _host(item.get("website") or item.get("domain") or "")
    return bool(domain and victim_host) and (victim_host == domain or victim_host.endswith("." + domain))


def _name_matches(company: dict, item: dict) -> bool:
    """True when the company name is a whole word of the victim name: 'free' matches 'Free SAS', not 'FreeComp'."""
    victim = (item.get("victim") or item.get("post_title") or "").lower()
    name = company.get("name", "").strip().lower()
    return bool(name) and re.search(r"\b" + re.escape(name) + r"\b", victim) is not None


def is_relevant(company: dict, item: dict) -> bool:
    """
    Should this API result trigger an alert? The API search matches substrings,
    so 'free' also returns 'FreeComp' or 'Freedom Corp': those are dropped,
    unless their website is on the company's domain.
    """
    return _domain_matches(company, item) or _name_matches(company, item)


def match_level(company: dict, item: dict) -> str:
    """
    How sure are we that this victim is really the company from the watchlist?
    CONFIRMED: the victim's website is on the company's domain.
    PROBABLE:  the company name appears as a whole word in the victim name.
    TO CHECK:  the websites differ (maybe another company with the same name),
               or the name is only part of another word.
    """
    domain = _host(company.get("domain", ""))
    victim_host = _host(item.get("website") or item.get("domain") or "")

    if domain and victim_host:
        if _domain_matches(company, item):
            return f"CONFIRMED (website {victim_host} is on {domain})"
        return f"TO CHECK (website {victim_host} is not on {domain})"

    if _name_matches(company, item):
        return f"PROBABLE (name '{company['name']}' found, no website to compare)"

    return f"TO CHECK (name '{company.get('name', '')}' only found inside another word)"


def build_alert(company: dict, item: dict) -> tuple[str, str]:
    """Build a readable email (subject, body) for one new victim."""
    victim = _one_line(item.get("victim") or item.get("post_title") or "unknown")
    criticality = company.get("criticality", "")
    prefix = f"[{criticality.upper()}] " if criticality else ""
    subject = f"{prefix}New ransomware victim detected: {victim}"

    level = match_level(company, item)
    group = item.get("group") or item.get("group_name") or "unknown"
    website = item.get("website") or item.get("domain") or ""
    leak_url = item.get("url") or item.get("post_url") or ""

    lines = [
        f"Supplier in your watchlist: {company['name']}",
        f"Criticality: {criticality or 'not set'}",
        f"Match: {level}",
        "",
        f"Victim: {defang(victim)}",
        f"Claimed by: {defang(_one_line(group))}",
        f"Discovered: {extract_date(item) or 'unknown'}",
        f"Victim website: {_host(website).replace('.', '[.]') or 'unknown'}",
        f"Leak site: {defang(leak_url) or 'unknown'}",
        f"Description: {defang(item.get('description') or 'none')}",
        "",
        "What to do:",
    ]

    if level.startswith("TO CHECK"):
        lines += [
            "1. First check that this is really your company: compare the victim name",
            "   and website with your supplier before raising an alert.",
            "2. If it is, handle it as a confirmed alert.",
        ]
    else:
        contact = company.get("contact") or "no contact in the watchlist"
        lines += [
            f"1. Call your contact at {company['name']} ({contact}) to confirm the incident.",
            "2. Review the access this supplier has to your systems (accounts, VPN, API keys).",
            "3. Watch for phishing that uses this supplier's name or stolen data.",
        ]

    lines += ["", "Links are defanged (hxxp, [.]): do not open them from this email."]
    return subject, "\n".join(lines)
