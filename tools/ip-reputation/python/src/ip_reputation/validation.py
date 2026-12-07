import ipaddress


class IndicatorValidationError(ValueError):
    """Raised when an IP indicator is invalid or not eligible for lookup."""


def validate_ip(value: str, allow_non_global: bool = False):
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise IndicatorValidationError("Invalid IPv4/IPv6 address.") from exc

    # Multicast addresses must be rejected explicitly: Python's is_global
    # classification can consider some multicast ranges globally scoped.
    if not allow_non_global and (not address.is_global or address.is_multicast):
        raise IndicatorValidationError(
            "Non-global, private, loopback, link-local, multicast or reserved "
            "IP addresses are blocked by default. No provider request was made."
        )

    return address
