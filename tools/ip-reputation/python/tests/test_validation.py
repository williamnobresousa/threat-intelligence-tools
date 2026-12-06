import pytest
from ip_reputation.validation import IndicatorValidationError, validate_ip

@pytest.mark.parametrize("value,version", [("8.8.8.8", 4), ("1.1.1.1", 4), ("2606:4700:4700::1111", 6)])
def test_accepts_global_addresses(value, version):
    assert validate_ip(value).version == version

@pytest.mark.parametrize("value", ["not-an-ip", "192.168.1.10", "10.0.0.1", "127.0.0.1", "169.254.1.1", "::1", "224.0.0.1", "0.0.0.0"])
def test_rejects_invalid_or_non_global_addresses(value):
    with pytest.raises(IndicatorValidationError):
        validate_ip(value)
