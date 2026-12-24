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
