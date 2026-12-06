import pytest

from phishing_intelligence.validation import (
    IndicatorValidationError,
    normalize_domain,
    normalize_ip,
    normalize_url,
)


def test_domain_normalization():
    assert normalize_domain("Example.COM.") == "example.com"


def test_domain_rejects_url_and_ip():
    with pytest.raises(IndicatorValidationError):
        normalize_domain("https://example.com")
    with pytest.raises(IndicatorValidationError):
        normalize_domain("192.0.2.1")


def test_ip_normalization():
    assert normalize_ip("2001:0db8::1") == "2001:db8::1"


def test_ip_rejects_invalid():
    with pytest.raises(IndicatorValidationError):
        normalize_ip("999.1.1.1")


def test_url_requires_absolute_http_url():
    assert normalize_url("https://example.com/login") == "https://example.com/login"
    with pytest.raises(IndicatorValidationError):
        normalize_url("example.com/login")


def test_url_rejects_filter_delimiters():
    with pytest.raises(IndicatorValidationError):
        normalize_url("https://example.com/a,b")
