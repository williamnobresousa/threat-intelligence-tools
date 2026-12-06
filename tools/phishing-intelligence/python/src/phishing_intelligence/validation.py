from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit


class IndicatorValidationError(ValueError):
    """Raised when an indicator is not valid for the requested lookup."""


_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)
_FILTER_DELIMITERS = {",", "(", ")", "~"}


def normalize_domain(value: str) -> str:
    candidate = value.strip().rstrip(".")
    if not candidate or any(char in candidate for char in "/:@?#[]"):
        raise IndicatorValidationError("Provide a hostname only, without scheme, path, port or query string.")
    try:
        candidate = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise IndicatorValidationError("Domain is not valid IDNA.") from exc
    if len(candidate) > 253 or "." not in candidate:
        raise IndicatorValidationError("Provide a fully qualified domain name.")
    labels = candidate.split(".")
    if any(not _DOMAIN_LABEL.fullmatch(label) for label in labels):
        raise IndicatorValidationError("Domain contains an invalid label.")
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return candidate
    raise IndicatorValidationError("An IP address was supplied where a domain was expected.")


def normalize_ip(value: str) -> str:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise IndicatorValidationError("Provide a valid IPv4 or IPv6 address.") from exc
    return str(address)


def normalize_url(value: str) -> str:
    candidate = value.strip()
    if not candidate or any(ord(char) < 32 for char in candidate):
        raise IndicatorValidationError("URL is empty or contains control characters.")
    parsed = urlsplit(candidate)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise IndicatorValidationError("Provide an absolute HTTP or HTTPS URL.")
    try:
        parsed.port
    except ValueError as exc:
        raise IndicatorValidationError("URL contains an invalid port.") from exc
    if any(char in candidate for char in _FILTER_DELIMITERS):
        raise IndicatorValidationError("URL contains characters that conflict with the API filter syntax; query it manually in the PhishStats interface.")
    return candidate
