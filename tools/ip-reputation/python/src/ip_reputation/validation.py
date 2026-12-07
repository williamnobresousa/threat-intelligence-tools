import ipaddress


class IndicatorValidationError(ValueError):
    """Raised when an IP indicator is invalid or not eligible for lookup."""


def validate_ip(value: str, allow_non_global: bool = False):
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise IndicatorValidationError("Invalid IPv4/IPv6 address.") from exc

    # Normalize IPv4-mapped IPv6 (::ffff:a.b.c.d) to plain IPv4 so providers
    # receive the canonical indicator and the type is reported correctly.
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped

    # Multicast addresses must be rejected explicitly: Python's is_global
    # classification can consider some multicast ranges globally scoped.
    if not allow_non_global and (not address.is_global or address.is_multicast):
        raise IndicatorValidationError(
            "Non-global, private, loopback, link-local, multicast or reserved "
            "IP addresses are blocked by default. No provider request was made."
        )

    return address
