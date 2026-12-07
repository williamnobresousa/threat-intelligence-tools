"""Provider behaviour with mocked HTTP responses. No network, no credentials."""
import requests

from ip_reputation.providers.abuseipdb import AbuseIPDBProvider
from ip_reputation.providers.otx import OTXProvider
from ip_reputation.providers.threatfox import ThreatFoxProvider


class FakeResponse:
    def __init__(self, status_code=200, payload=None, bad_json=False):
        self.status_code = status_code
        self._payload = payload
        self._bad_json = bad_json

    def json(self):
        if self._bad_json:
            raise ValueError("bad json")
        return self._payload


def patch(provider, response=None, exc=None):
    def fake_request(method, url, **kwargs):
        if exc:
            raise exc
        return response
    provider.session.request = fake_request
    return provider


def test_abuseipdb_success_maps_fields():
    payload = {"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 0, "totalReports": 2, "lastReportedAt": None}}
    result = patch(AbuseIPDBProvider(5, "k"), FakeResponse(payload=payload)).lookup("8.8.8.8")
    assert result.status == "success"
    assert result.data["total_reports"] == 2


def test_abuseipdb_rate_limited_and_auth_error():
    assert patch(AbuseIPDBProvider(5, "k"), FakeResponse(429)).lookup("8.8.8.8").status == "rate_limited"
    result = patch(AbuseIPDBProvider(5, "k"), FakeResponse(401)).lookup("8.8.8.8")
    assert result.status == "error" and result.error["code"] == "authentication_error"


def test_timeout_and_network_errors_are_isolated():
    assert patch(AbuseIPDBProvider(5, "k"), exc=requests.Timeout()).lookup("8.8.8.8").status == "timeout"
    assert patch(OTXProvider(5, "k"), exc=requests.ConnectionError()).lookup("8.8.8.8", 4).status == "error"


def test_invalid_json_is_reported_as_error():
    result = patch(ThreatFoxProvider(5, "k"), FakeResponse(bad_json=True)).lookup("8.8.8.8")
    assert result.status == "error" and result.error["code"] == "invalid_response"


def test_otx_no_match_and_success():
    assert patch(OTXProvider(5, "k"), FakeResponse(payload={"pulse_info": {"count": 0, "pulses": []}})).lookup("8.8.8.8", 4).status == "no_match"
    result = patch(OTXProvider(5, "k"), FakeResponse(payload={"pulse_info": {"count": 1, "pulses": [{}]}})).lookup("8.8.8.8", 4)
    assert result.status == "success" and result.data["pulse_count"] == 1


def test_threatfox_matches_ip_port_iocs_and_discards_lookalikes():
    payload = {"query_status": "ok", "data": [
        {"ioc": "1.2.3.4:443"},
        {"ioc": "1.2.3.45:80"},   # substring lookalike, must be discarded
        {"ioc": "1.2.3.4"},
    ]}
    result = patch(ThreatFoxProvider(5, "k"), FakeResponse(payload=payload)).lookup("1.2.3.4")
    assert result.status == "success"
    assert [r["ioc"] for r in result.data] == ["1.2.3.4:443", "1.2.3.4"]


def test_threatfox_no_result():
    result = patch(ThreatFoxProvider(5, "k"), FakeResponse(payload={"query_status": "no_result", "data": "none"})).lookup("1.2.3.4")
    assert result.status == "no_match"


def test_threatfox_only_lookalikes_is_no_match():
    payload = {"query_status": "ok", "data": [{"ioc": "1.2.3.45:80"}]}
    assert patch(ThreatFoxProvider(5, "k"), FakeResponse(payload=payload)).lookup("1.2.3.4").status == "no_match"
