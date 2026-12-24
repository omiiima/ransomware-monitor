import pytest

from ransomware_monitor.report import build_alert, is_relevant, match_level

COMPANY = {"name": "Free", "domain": "free.fr", "criticality": "high", "contact": "soc@free.example"}
NISSAN = {"name": "Nissan", "domain": "nissan-global.com;nissancapital.com"}  # several domains


@pytest.mark.parametrize("company, item, expected", [
    (COMPANY, {"victim": "Free", "website": "https://www.free.fr/"}, "CONFIRMED"),
    (COMPANY, {"victim": "Free Mobile", "domain": "mobile.free.fr"}, "CONFIRMED"),
    (COMPANY, {"victim": "Freedom Corp", "website": "freedom.example"}, "TO CHECK"),
    (COMPANY, {"victim": "Fake", "website": "notfree.fr"}, "TO CHECK"),
    ({"name": "Free"}, {"post_title": "Free SAS"}, "PROBABLE"),
    ({"name": "Free"}, {"post_title": "Freedom Corp"}, "TO CHECK"),
    (NISSAN, {"victim": "Nissan Capital", "website": "www.nissancapital.com"}, "CONFIRMED"),  # subsidiary
    (NISSAN, {"victim": "Nissan Dubai", "website": "nissan-dubai.com"}, "TO CHECK"),
])
def test_match_level(company, item, expected):
    assert match_level(company, item).startswith(expected)


@pytest.mark.parametrize("company, item, expected", [
    ({"name": "Free"}, {"post_title": "Free"}, True),
    ({"name": "Free"}, {"post_title": "Free SAS"}, True),
    ({"name": "Free"}, {"post_title": "FreeComp"}, False),
    ({"name": "Free"}, {"post_title": "Freedom Corp"}, False),
    (COMPANY, {"victim": "Iliad", "website": "https://free.fr"}, True),  # other name, same domain
    (COMPANY, {"victim": "James Free Jewelers", "website": "jamesfree.example"}, False),  # homonym
    (COMPANY, {"victim": "bank free data.", "website": "bank.example"}, False),  # common word
    ({"name": "Free"}, {"victim": "James Free Jewelers", "website": "jamesfree.example"}, True),  # no domain to compare
])
def test_is_relevant(company, item, expected):
    assert is_relevant(company, item) is expected


def test_alert_is_readable_and_has_actions():
    subject, body = build_alert(COMPANY, {"victim": "Free", "website": "free.fr", "group": "example-group"})
    assert subject == "🔴 [HIGH] New ransomware victim detected: Free"
    assert "Claimed by: example-group" in body
    assert "1. Call your contact" in body
    assert "{" not in body  # no more raw JSON


@pytest.mark.parametrize("item, expected, forbidden", [
    ({"description": "See http://evil.example/x"}, "hxxp://evil[.]example", "http://evil"),
    ({"url": "https://evil.example/ransomware.live"}, "hxxps://evil[.]example", "https://evil"),
    ({"description": "Mirror: www.evil.example"}, "www[.]evil[.]example", "www.evil.example"),
    ({"description": "Mirror: abcdef.onion"}, "abcdef[.]onion", "abcdef.onion"),
    ({"description": "Server: 203.0.113.5"}, "203[.]0[.]113[.]5", "203.0.113.5"),
    ({"website": "https://www.free.fr"}, "website www[.]free[.]fr is on free[.]fr", "www.free.fr"),  # match line
    ({"description": "Data stolen. See below"}, "Data stolen. See below", None),  # normal text is kept
])
def test_nothing_from_the_attackers_is_clickable(item, expected, forbidden):
    _, body = build_alert(COMPANY, {"victim": "Free", **item})
    assert expected in body
    if forbidden:
        assert forbidden not in body


@pytest.mark.parametrize("victim, expected", [
    ("Free\nBcc: x@evil.example", "Free Bcc: x@evil.example"),  # no extra email header
    ("Free\x1b[2J\x00", "Free [2J"),  # no control characters
])
def test_subject_is_one_clean_line(victim, expected):
    subject, _ = build_alert(COMPANY, {"victim": victim})
    assert subject == f"🟠 [HIGH] New ransomware victim detected: {expected}"


def test_skipped_results_cannot_be_emailed():
    with pytest.raises(ValueError):
        build_alert(COMPANY, {"victim": "Freedom Corp", "website": "freedom.example"})
