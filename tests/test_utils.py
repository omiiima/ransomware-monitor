from datetime import datetime, timedelta

import pytest

from ransomware_monitor.utils import load_last_checked, parse_date, save_last_checked


def test_parse_date_accepts_iso_date_with_z():
    date_str = "2025-11-22T10:00:00Z"
    expected_date = datetime(2025, 11, 22, 10, 0, 0)
    assert parse_date(date_str) == expected_date, f"Expected {expected_date}, but got {parse_date(date_str)}"


def test_parse_date_converts_offset_to_utc():
    assert parse_date("2025-11-22T10:00:00+02:00") == datetime(2025, 11, 22, 8, 0, 0)


def test_parse_date_accepts_iso_date_with_microseconds():
    assert parse_date("2025-11-22T10:00:00.123456") == datetime(2025, 11, 22, 10, 0, 0, 123456)


def test_parse_date_still_accepts_slash_format():
    assert parse_date("2025/11/22") == datetime(2025, 11, 22)


def test_last_checked_is_saved_and_loaded(tmp_path):
    path = str(tmp_path / "last_checked.json")
    date = datetime(2025, 1, 3, 10, 0, 0, 123456)
    save_last_checked(path, date)
    assert load_last_checked(path) == date


@pytest.mark.parametrize("content", [None, "", "not a date"])
def test_missing_or_invalid_last_checked_defaults_to_yesterday(tmp_path, content):
    path = tmp_path / "last_checked.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    yesterday = datetime.now() - timedelta(days=1)
    assert abs(load_last_checked(str(path)) - yesterday) < timedelta(minutes=1)
