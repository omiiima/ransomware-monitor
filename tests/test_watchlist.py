import pytest

from ransomware_monitor.watchlist import load_watchlist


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
