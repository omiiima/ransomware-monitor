import re
from urllib.parse import urlsplit
from ransomware_monitor.utils import extract_date


def _one_line(text) -> str:
    """Collapse any text to a single line, without control characters (no header injection in the subject)."""
    return " ".join("".join(c if c.isprintable() else " " for c in str(text)).split())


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


def _domains(company: dict) -> list[str]:
    """The company's domains: the watchlist accepts several, separated by ';' (subsidiaries)."""
    return [d for d in (_host(part) for part in company.get("domain", "").split(";")) if d]


def _domain_matches(company: dict, item: dict) -> bool:
    """True when the victim's website is one of the company's domains or one of their subdomains."""
    victim_host = _host(item.get("website") or item.get("domain") or "")
    return bool(victim_host) and any(victim_host == d or victim_host.endswith("." + d) for d in _domains(company))


def _name_matches(company: dict, item: dict) -> bool:
    """True when the company name is a whole word of the victim name: 'free' matches 'Free SAS', not 'FreeComp'."""
    victim = (item.get("victim") or item.get("post_title") or "").lower()
    name = company.get("name", "").strip().lower()
    return bool(name) and re.search(r"\b" + re.escape(name) + r"\b", victim) is not None


def skip_reason(company: dict, item: dict) -> str | None:
    """
    Why this API result should NOT trigger an alert, or None if it should.
    - The API search matches substrings: 'free' also returns 'FreeComp'.
    - 'free' is also a common word ('free data', 'James Free Jewelers'): when both
      websites are known and differ, it is another company.
    """
    if _domain_matches(company, item):
        return None
    victim_host = _host(item.get("website") or item.get("domain") or "")
    domains = _domains(company)
    if domains and victim_host:
        return f"website {victim_host} is not on {', '.join(domains)}"
    if _name_matches(company, item):
        return None
    return f"name '{company.get('name', '')}' only found inside another word"


def is_relevant(company: dict, item: dict) -> bool:
    """Should this API result trigger an alert? See skip_reason."""
    return skip_reason(company, item) is None


def match_level(company: dict, item: dict) -> str:
    """
    How sure are we that this victim is really the company from the watchlist?
    CONFIRMED: the victim's website is on the company's domain.
    PROBABLE:  the company name appears as a whole word in the victim name.
    TO CHECK:  the websites differ (maybe another company with the same name),
               or the name is only part of another word. The monitor does not
               email these results (see skip_reason).
    """
    domains = _domains(company)
    victim_host = _host(item.get("website") or item.get("domain") or "")

    if domains and victim_host:
        if _domain_matches(company, item):
            domain = next(d for d in domains if victim_host == d or victim_host.endswith("." + d))
            return f"CONFIRMED (website {victim_host} is on {domain})"
        return f"TO CHECK (website {victim_host} is not on {', '.join(domains)})"

    if _name_matches(company, item):
        return f"PROBABLE (name '{company['name']}' found, no website to compare)"

    return f"TO CHECK (name '{company.get('name', '')}' only found inside another word)"


# One colour = one meaning: how sure the match is. The word is always written next to it.
LEVELS = {
    "CONFIRMED": ("🔴", "your supplier {name} is listed as a ransomware victim"),
    "PROBABLE": ("🟠", "a ransomware victim has the same name as your supplier {name}"),
}
RULE = "-" * 60


def build_alert(company: dict, item: dict) -> tuple[str, str]:
    """
    Build a readable plain-text email (subject, body) for one new victim.
    Plain text on purpose: no HTML, so nothing written by the attackers can be rendered.
    Only for results that passed skip_reason: a TO CHECK result is never emailed.
    """
    if skip_reason(company, item):
        raise ValueError(f"Not an alert: {skip_reason(company, item)}")
    victim = _one_line(item.get("victim") or item.get("post_title") or "unknown")
    criticality = company.get("criticality", "")
    prefix = f"[{criticality.upper()}] " if criticality else ""

    level = match_level(company, item)
    short_level = level.split(" (")[0]
    icon, headline = LEVELS[short_level]
    subject = f"{icon} {prefix}New ransomware victim detected: {victim}"

    group = item.get("group") or item.get("group_name") or "unknown"
    website = item.get("website") or item.get("domain") or ""
    leak_url = item.get("url") or item.get("post_url") or ""

    lines = [
        f"{icon} {short_level}: {headline.format(name=company['name'])}",
        RULE,
        f"Supplier: {company['name']}",
        f"Criticality: {criticality.upper() or 'not set'}",
        f"Match: {icon} {defang(level)}",
        "",
        "WHAT TO DO",
    ]

    contact = company.get("contact") or "no contact in the watchlist"
    lines += [
        f"1. Call your contact at {company['name']} ({contact}) to confirm the incident.",
        "2. Review the access this supplier has to your systems (accounts, VPN, API keys).",
        "3. Watch for phishing that uses this supplier's name or stolen data.",
    ]

    lines += [
        "",
        "DETAILS FROM THE LEAK SITE (written by the attackers, not verified)",
        f"Victim: {defang(victim)}",
        f"Claimed by: {defang(_one_line(group))}",
        f"Discovered: {extract_date(item) or 'unknown'}",
        f"Victim website: {_host(website).replace('.', '[.]') or 'unknown'}",
        f"Leak site: {defang(leak_url) or 'unknown'}",
        f"Description: {defang(item.get('description') or 'none')}",
        "",
        RULE,
        "Links are defanged (hxxp, [.]): do not open them from this email.",
        "A CONFIRMED match means the leak site lists your supplier's domain,",
        "not that the attack itself is verified.",
        "Match levels: 🔴 CONFIRMED (website on your supplier's domain)  🟠 PROBABLE (same name, no website)",
    ]
    return subject, "\n".join(lines)
