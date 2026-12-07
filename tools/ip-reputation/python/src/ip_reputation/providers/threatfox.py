from requests import RequestException, Timeout
from ..models import ProviderResult
from .base import Provider, ProviderHTTPError, utc_now

def _ioc_host(ioc) -> str | None:
    """Return the host part of a ThreatFox ip or ip:port IOC."""
    if not isinstance(ioc, str):
        return None
    ioc = ioc.strip()
    if ioc.startswith("["):  # [ipv6]:port
        return ioc[1:].split("]", 1)[0]
    if ioc.count(":") == 1:  # ipv4:port
        return ioc.split(":", 1)[0]
    return ioc  # bare IPv4 or IPv6


class ThreatFoxProvider(Provider):
    name = "threatfox"
    endpoint = "https://threatfox-api.abuse.ch/api/v1/"

    def __init__(self, timeout: float, auth_key: str | None):
        super().__init__(timeout)
        self.auth_key = auth_key

    def lookup(self, ip: str) -> ProviderResult:
        if not self.auth_key or not self.auth_key.strip():
            return ProviderResult(self.name, "not_configured")
        queried_at = utc_now()
        try:
            _, payload = self.request_json("POST", self.endpoint, headers={"Auth-Key": self.auth_key}, json={"query": "search_ioc", "search_term": ip, "exact_match": False})
            if not isinstance(payload, dict):
                raise ProviderHTTPError("invalid_payload", "Unexpected response.", False)
            query_status = payload.get("query_status")
            if query_status == "no_result":
                return ProviderResult(self.name, "no_match", data=[], queried_at=queried_at)
            if query_status != "ok":
                return ProviderResult(self.name, "error", queried_at=queried_at, error={"code": "provider_status", "message": "ThreatFox did not return query_status=ok.", "retryable": False})
            raw = payload.get("data") or []
            # ThreatFox stores IP IOCs as "ip:port", so the lookup is a substring
            # search; keep only records whose host part equals the queried IP.
            records = [r for r in raw if isinstance(r, dict) and _ioc_host(r.get("ioc")) == ip] if isinstance(raw, list) else []
            return ProviderResult(self.name, "success" if records else "no_match", data=records, queried_at=queried_at)
        except ProviderHTTPError as exc:
            status = "rate_limited" if exc.code == "rate_limited" else "error"
            return ProviderResult(self.name, status, queried_at=queried_at, error={"code": exc.code, "message": str(exc), "retryable": exc.retryable})
        except Timeout:
            return ProviderResult(self.name, "timeout", queried_at=queried_at, error={"code": "request_timeout", "message": "Provider request timed out.", "retryable": True})
        except RequestException:
            return ProviderResult(self.name, "error", queried_at=queried_at, error={"code": "network_error", "message": "Network request failed.", "retryable": True})
