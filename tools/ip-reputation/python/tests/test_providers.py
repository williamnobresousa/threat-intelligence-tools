from ip_reputation.providers.abuseipdb import AbuseIPDBProvider
from ip_reputation.providers.threatfox import ThreatFoxProvider
from ip_reputation.providers.otx import OTXProvider


def test_missing_abuseipdb_key_does_not_make_request():
    result = AbuseIPDBProvider(5, None).lookup("8.8.8.8")
    assert result.status == "not_configured"


def test_missing_threatfox_key_does_not_make_request():
    result = ThreatFoxProvider(5, None).lookup("8.8.8.8")
    assert result.status == "not_configured"


def test_missing_otx_key_does_not_make_request():
    result = OTXProvider(5, None).lookup("8.8.8.8", 4)
    assert result.status == "not_configured"
