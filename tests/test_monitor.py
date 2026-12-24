from datetime import datetime

import pytest

import monitor

START = datetime(2025, 1, 1)


@pytest.fixture
def run_monitor(monkeypatch, tmp_path):
    """Run the monitor for a few cycles with a fake API and a fake mailbox."""

    def run(victims, cycles=1, failed_sends=0, api_down_for=None):
        # victims: a list (one company) or a dict {company: list}
        # api_down_for: company whose API call fails during the first cycle
        if isinstance(victims, list):
            victims = {"nissan": victims}
        sent = []
        attempts = 0
        done = 0

        def fake_search(name, limit):
            if name == api_down_for and done == 0:
                raise RuntimeError("API down")
            return victims[name]

        def fake_send(subject, body, to_email):
            nonlocal attempts
            attempts += 1
            if attempts <= failed_sends:
                return False  # email not delivered
            sent.append(subject)
            return True

        def fake_sleep(seconds):
            nonlocal done
            done += 1
            if done >= cycles:
                raise KeyboardInterrupt  # leave the infinite loop, like Ctrl+C

        monkeypatch.setattr(monitor, "search_by_name", fake_search)
        monkeypatch.setattr(monitor, "send_alert_email", fake_send)
        monkeypatch.setattr(monitor.time, "sleep", fake_sleep)
        monkeypatch.setattr(monitor, "LAST_CHECK_FILE", str(tmp_path / "last_checked.json"))

        monitor.monitor_companies([{"name": name} for name in victims], start_date=START)
        return sent

    return run


def test_alerts_only_for_new_victims(run_monitor):
    victims = [
        {"post_title": "Nissan A", "date": "2024-12-02T10:00:00Z"},
        {"post_title": "Nissan B", "date": "2025-01-03T10:00:00Z"},
    ]
    sent = run_monitor(victims, cycles=1)
    assert sent == [ "New ransomware victim detected: Nissan B"]  # only the new victim should trigger an alert

def test_no_duplicate_alert_on_second_cycle(run_monitor):
    victims = [
        {"post_title": "Nissan A", "date": "2025-01-02T10:00:00Z"},
        {"post_title": "Nissan B", "date": "2025-01-03T10:00:00Z"},
    ]
    sent = run_monitor(victims, cycles=2)
    assert len(sent) == 2


def test_retries_alert_when_email_fails(run_monitor):
    victims = [
        {"post_title": "Nissan A", "date": "2025-01-02T10:00:00Z"},
    ]
    sent = run_monitor(victims, cycles=2, failed_sends=1)
    assert sent == ["New ransomware victim detected: Nissan A"]  # should retry and eventually send


def test_failed_alert_is_not_lost_when_a_later_one_succeeds(run_monitor):
    victims = [
        {"post_title": "Nissan A", "date": "2025-01-02T10:00:00Z"},
        {"post_title": "Nissan B", "date": "2025-01-03T10:00:00Z"},
    ]
    sent = run_monitor(victims, cycles=2, failed_sends=1)
    assert "New ransomware victim detected: Nissan A" in sent


def test_no_duplicate_once_a_failed_alert_is_resent(run_monitor):
    victims = [{"post_title": "Nissan A", "date": "2025-01-02T10:00:00Z"}]
    sent = run_monitor(victims, cycles=3, failed_sends=1)
    assert sent == ["New ransomware victim detected: Nissan A"]


def test_api_failure_does_not_lose_victims(run_monitor):
    victims = {
        "nissan": [{"post_title": "Nissan A", "date": "2025-01-02T10:00:00Z"}],
        "toyota": [{"post_title": "Toyota B", "date": "2025-01-03T10:00:00Z"}],
    }
    sent = run_monitor(victims, cycles=2, api_down_for="nissan")
    assert "New ransomware victim detected: Nissan A" in sent


def test_current_api_fields_are_used(run_monitor):
    # Names from the Pro API docs. On 2026-12-11 the live API still sent
    # post_title, group_name and published, so both sets must work.
    victims = [
        {
            "victim": "Nissan A",
            "group": "example-group",
            "attackdate": "2024-12-20T00:00:00+00:00",  # before START
            "discovered": "2025-01-02T10:00:00.123456+00:00",  # after START
        }
    ]
    assert run_monitor(victims) == ["New ransomware victim detected: Nissan A"]


def test_no_alert_when_name_is_only_part_of_another_word(run_monitor):
    # The API matches substrings: searching 'free' also returns 'FreeComp'
    victims = {"free": [
        {"post_title": "FreeComp", "date": "2025-01-02T10:00:00Z"},
        {"post_title": "Free", "date": "2025-01-03T10:00:00Z"},
    ]}
    assert run_monitor(victims) == ["New ransomware victim detected: Free"]
