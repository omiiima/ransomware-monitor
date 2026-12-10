from datetime import datetime

from utils import parse_date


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
