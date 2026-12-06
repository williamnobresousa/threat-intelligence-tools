import ipaddress

class IndicatorValidationError(ValueError):
    pass

def validate_ip(value: str, allow_non_global: bool = False):
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise IndicatorValidationError("Invalid IPv4/IPv6 address.") from exc
    if not allow_non_global and not address.is_global:
        raise IndicatorValidationError("Non-global, private, loopback, link-local, multicast or reserved IPs are blocked by default. No provider request was made.")
    return address
