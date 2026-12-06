from requests import RequestException, Timeout
from ..models import ProviderResult
from .base import Provider, ProviderHTTPError, utc_now

class OTXProvider(Provider):
    name = "otx"
    endpoint = "https://otx.alienvault.com/api/v1/indicators"

    def __init__(self, timeout: float, api_key: str | None):
        super().__init__(timeout)
        self.api_key = api_key

    def lookup(self, ip: str, version: int) -> ProviderResult:
        if not self.api_key or not self.api_key.strip():
            return ProviderResult(self.name, "not_configured")
        queried_at = utc_now()
        kind = "IPv4" if version == 4 else "IPv6"
        headers = {"X-OTX-API-KEY": self.api_key} if self.api_key else {}
        try:
            _, payload = self.request_json("GET", f"{self.endpoint}/{kind}/{ip}/general", headers=headers)
            pulse_info = payload.get("pulse_info", {}) if isinstance(payload, dict) else {}
            count = pulse_info.get("count", 0)
            return ProviderResult(self.name, "success" if count else "no_match", data={"indicator": ip, "pulse_count": count, "pulses": pulse_info.get("pulses", [])}, queried_at=queried_at)
        except ProviderHTTPError as exc:
            status = "rate_limited" if exc.code == "rate_limited" else "error"
            return ProviderResult(self.name, status, queried_at=queried_at, error={"code": exc.code, "message": str(exc), "retryable": exc.retryable})
        except Timeout:
            return ProviderResult(self.name, "timeout", queried_at=queried_at, error={"code": "request_timeout", "message": "Provider request timed out.", "retryable": True})
        except RequestException:
            return ProviderResult(self.name, "error", queried_at=queried_at, error={"code": "network_error", "message": "Network request failed.", "retryable": True})
