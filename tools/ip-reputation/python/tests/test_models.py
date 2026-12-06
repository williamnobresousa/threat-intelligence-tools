from ip_reputation.models import ProviderResult, ScanResult

def test_scan_does_not_invent_a_universal_verdict():
    result = ScanResult(
        indicator={"value": "8.8.8.8", "type": "ipv4", "is_public": True},
        started_at="2026-12-06T00:00:00+00:00",
        completed_at="2026-12-06T00:00:01+00:00",
        providers=[ProviderResult("abuseipdb", "no_match"), ProviderResult("otx", "not_configured")],
    ).to_dict()
    assert result["assessment"]["classification"] == "insufficient_evidence"
    assert result["assessment"]["evidence_count"] == 0
    assert result["providers"][0]["status"] == "no_match"
    assert result["providers"][1]["status"] == "not_configured"
