import ipaddress
import re

_LABEL = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")

class DomainValidationError(ValueError):
    pass

def normalize_domain(value: str) -> str:
    candidate = value.strip().rstrip(".")
    if not candidate or "://" in candidate or "/" in candidate or "*" in candidate or "@" in candidate:
        raise DomainValidationError("Provide a domain name only (no URL, path, wildcard or email address).")
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        pass
    else:
        raise DomainValidationError("IP addresses are not valid domain search terms for this tool.")
    try:
        ascii_name = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise DomainValidationError("Domain could not be converted to IDNA ASCII.") from exc
    if len(ascii_name) > 253:
        raise DomainValidationError("Domain exceeds the maximum DNS name length.")
    labels = ascii_name.split(".")
    if len(labels) < 2 or any(not _LABEL.fullmatch(label) for label in labels):
        raise DomainValidationError("Provide a valid fully qualified domain name.")
    return ascii_name
