import pytest

from report import build_alert, is_relevant, match_level
from watchlist import load_watchlist

COMPANY = {"name": "Free", "domain": "free.fr", "criticality": "high", "contact": "soc@free.example"}


@pytest.mark.parametrize("company, item, expected", [
    (COMPANY, {"victim": "Free", "website": "https://www.free.fr/"}, "CONFIRMED"),
    (COMPANY, {"victim": "Free Mobile", "domain": "mobile.free.fr"}, "CONFIRMED"),
    (COMPANY, {"victim": "Freedom Corp", "website": "freedom.example"}, "TO CHECK"),
    (COMPANY, {"victim": "Fake", "website": "notfree.fr"}, "TO CHECK"),
    ({"name": "Free"}, {"post_title": "Free SAS"}, "PROBABLE"),
    ({"name": "Free"}, {"post_title": "Freedom Corp"}, "TO CHECK"),
])
def test_match_level(company, item, expected):
    assert match_level(company, item).startswith(expected)


@pytest.mark.parametrize("company, item, expected", [
    ({"name": "Free"}, {"post_title": "Free"}, True),
    ({"name": "Free"}, {"post_title": "Free SAS"}, True),
    ({"name": "Free"}, {"post_title": "FreeComp"}, False),
    ({"name": "Free"}, {"post_title": "Freedom Corp"}, False),
    (COMPANY, {"victim": "Iliad", "website": "https://free.fr"}, True),  # other name, same domain
])
def test_is_relevant(company, item, expected):
    assert is_relevant(company, item) is expected


def test_alert_is_readable_and_has_actions():
    subject, body = build_alert(COMPANY, {"victim": "Free", "website": "free.fr", "group": "example-group"})
    assert subject == "🔴 [HIGH] New ransomware victim detected: Free"
    assert "Claimed by: example-group" in body
    assert "1. Call your contact" in body
    assert "{" not in body  # no more raw JSON


def test_doubtful_match_asks_to_check_first():
    _, body = build_alert(COMPANY, {"victim": "Freedom Corp", "website": "freedom.example"})
    assert "First check that this is really your company" in body
    assert "Call your contact" not in body


def test_criminals_links_are_not_clickable():
    item = {"victim": "Free\nBcc: x@evil.example", "description": "See http://evil.example/x", "url": "https://evil.example/ransomware.live"}
    subject, body = build_alert(COMPANY, item)
    assert "\n" not in subject
    assert "http://evil" not in body and "https://evil" not in body
    assert "hxxp://evil[.]example" in body


def test_watchlist_csv(tmp_path):
    path = tmp_path / "watchlist.csv"
    path.write_text("name,domain,criticality,contact\nFree,free.fr,High,\n,,,\n", encoding="utf-8")
    assert load_watchlist(str(path)) == [{"name": "Free", "domain": "free.fr", "criticality": "high", "contact": ""}]


def test_watchlist_refuses_unknown_criticality(tmp_path):
    path = tmp_path / "watchlist.csv"
    path.write_text("name,criticality\nFree,urgent\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_watchlist(str(path))


def test_watchlist_text_file_still_works(tmp_path):
    path = tmp_path / "companies.txt"
    path.write_text("nissan\n\nfree\n", encoding="utf-8")
    assert load_watchlist(str(path)) == [{"name": "nissan"}, {"name": "free"}]


def test_bare_domains_and_ips_are_not_clickable():
    item = {"victim": "Free", "website": "free.fr",
            "description": "Data stolen. Mirrors: www.evil.example, abcdef.onion, 203.0.113.5"}
    _, body = build_alert(COMPANY, item)
    assert "www[.]evil[.]example" in body
    assert "abcdef[.]onion" in body
    assert "203[.]0[.]113[.]5" in body
    assert "evil.example" not in body and "203.0.113.5" not in body
    assert "Data stolen. Mirrors:" in body  # normal sentences are not changed


def test_match_line_is_defanged():
    # The victim's website comes from the leak site: it must not be clickable either
    _, body = build_alert(COMPANY, {"victim": "Free", "website": "https://www.free.fr"})
    assert "Match: 🔴 CONFIRMED (website www[.]free[.]fr is on free[.]fr)" in body
    assert "www.free.fr" not in body


def test_control_characters_are_removed_from_subject():
    subject, _ = build_alert(COMPANY, {"victim": "Free\x1b[2J\x00"})
    assert subject == "🟠 [HIGH] New ransomware victim detected: Free [2J"
