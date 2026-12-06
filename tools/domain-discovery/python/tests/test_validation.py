import pytest
from domain_discovery.validation import DomainValidationError, normalize_domain

@pytest.mark.parametrize("value,expected", [("Example.COM", "example.com"), (" example.com. ", "example.com"), ("münich.example", "xn--mnich-kva.example")])
def test_normalizes_domain(value, expected):
    assert normalize_domain(value) == expected

@pytest.mark.parametrize("value", ["", "https://example.com", "example.com/path", "*.example.com", "user@example.com", "127.0.0.1", "localhost", "bad_domain.com"])
def test_rejects_invalid_search_terms(value):
    with pytest.raises(DomainValidationError):
        normalize_domain(value)
