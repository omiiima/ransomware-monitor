import json

import pytest
import requests

from ransomware_monitor import api

FAKE_KEY = "FAKE-KEY-123"


@pytest.fixture
def fake_api(monkeypatch):
    """Replace requests.get: same status and payload for every call, returns the called URLs."""

    def setup(status, payload=None):
        calls = []

        def fake_get(url, params=None, headers=None, timeout=None):
            response = requests.Response()
            response.status_code = status
            response.url = requests.Request("GET", url, params=params).prepare().url
            calls.append(response.url)
            response._content = json.dumps(payload).encode()
            return response

        monkeypatch.setattr(api, "API_KEY", FAKE_KEY)
        monkeypatch.setattr(api.requests, "get", fake_get)
        return calls

    return setup


@pytest.mark.parametrize("payload", [[], {}, {"results": []}, {"victims": []}])
def test_empty_response_returns_no_victims(fake_api, payload):
    fake_api(200, payload)
    assert api.search_by_name("nissan") == []


def test_api_key_is_not_leaked_in_error(fake_api):
    fake_api(401, {"error": "Unauthorized"})
    with pytest.raises(RuntimeError) as error:
        api.search_by_name("nissan")
    assert FAKE_KEY not in str(error.value)


def test_search_never_falls_back_to_other_endpoints(fake_api):
    calls =fake_api(429, {"error": "Too Many Requests"})
    with pytest.raises(RuntimeError) as error:
        api.search_by_name("nissan")
    assert len(calls) == 1
    assert "victims/search" in calls[0]


def test_api_key_is_not_leaked_when_requests_fails_before_sending(monkeypatch):
    # Real case on 2026-12-24: requests quoted the header value, so the key, in its error
    def failing_get(url, params=None, headers=None, timeout=None):
        raise requests.exceptions.InvalidHeader(f"Invalid header value: '{headers['X-API-KEY']}'")

    monkeypatch.setattr(api, "API_KEY", FAKE_KEY)
    monkeypatch.setattr(api.requests, "get", failing_get)
    with pytest.raises(RuntimeError) as error:
        api.search_by_name("nissan")
    assert FAKE_KEY not in str(error.value)
    assert "[REDACTED]" in str(error.value)
    assert error.value.__cause__ is None and error.value.__suppress_context__  # not in the traceback either


def test_spaces_around_the_key_are_removed(monkeypatch):
    # Docker --env-file keeps them, python-dotenv does not
    sent = {}

    def fake_get(url, params=None, headers=None, timeout=None):
        sent.update(headers)
        response = requests.Response()
        response.status_code = 200
        response._content = b"[]"
        return response

    monkeypatch.setattr(api, "API_KEY", f" {FAKE_KEY} ")
    monkeypatch.setattr(api.requests, "get", fake_get)
    api.search_by_name("nissan")
    assert sent["X-API-KEY"] == FAKE_KEY


@pytest.mark.parametrize("bad_key", ["FAKE KEY", "FAKE\nKEY", "FAKE\x00KEY"])
def test_malformed_key_is_refused_without_showing_it(monkeypatch, bad_key):
    monkeypatch.setattr(api, "API_KEY", bad_key)
    with pytest.raises(ValueError) as error:
        api.api_request("/victims/search")
    assert "FAKE" not in str(error.value)
