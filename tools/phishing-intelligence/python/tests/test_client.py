import requests

from phishing_intelligence.client import PhishStatsClient, PhishStatsError


class FakeResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self.ok = 200 <= status_code < 400
        self._payload = payload

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class FakeSession:
    def __init__(self, response):
        self.response = response
        self.kwargs = None

    def get(self, *args, **kwargs):
        self.kwargs = kwargs
        return self.response


def test_lookup_success_and_api_key_header():
    session = FakeSession(FakeResponse(payload=[{"id": 10, "domain": "example.com"}]))
    result = PhishStatsClient(api_key="psk_test", session=session).lookup("domain", "example.com")
    assert result["status"] == "success"
    assert result["summary"]["record_count"] == 1
    assert session.kwargs["headers"]["X-API-Key"] == "psk_test"
    assert session.kwargs["params"]["_where"] == "(domain,eq,example.com)"


def test_empty_result_is_no_match():
    result = PhishStatsClient(session=FakeSession(FakeResponse(payload=[]))).lookup("ip", "203.0.113.8")
    assert result["status"] == "no_match"


def test_rate_limit_is_not_no_match():
    try:
        PhishStatsClient(session=FakeSession(FakeResponse(status_code=429, payload={}))).lookup("domain", "example.com")
    except PhishStatsError as exc:
        assert exc.status == "rate_limited"
    else:
        raise AssertionError("Expected PhishStatsError")


def test_invalid_response_is_error():
    try:
        PhishStatsClient(session=FakeSession(FakeResponse(payload={"unexpected": "object"}))).lookup("domain", "example.com")
    except PhishStatsError as exc:
        assert exc.status == "error"
    else:
        raise AssertionError("Expected PhishStatsError")
