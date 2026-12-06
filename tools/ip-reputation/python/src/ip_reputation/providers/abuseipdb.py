from requests import RequestException, Timeout
from ..models import ProviderResult
from .base import Provider, ProviderHTTPError, utc_now

class AbuseIPDBProvider(Provider):
    name = "abuseipdb"
    endpoint = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self, timeout: float, api_key: str | None, max_age_days: int = 30):
        super().__init__(timeout)
        self.api_key = api_key
        self.max_age_days = max_age_days

    def lookup(self, ip: str) -> ProviderResult:
        if not self.api_key or not self.api_key.strip():
            return ProviderResult(self.name, "not_configured")
        queried_at = utc_now()
        try:
            _, payload = self.request_json("GET", self.endpoint, headers={"Key": self.api_key}, params={"ipAddress": ip, "maxAgeInDays": self.max_age_days})
            data = payload.get("data") if isinstance(payload, dict) else None
            if not isinstance(data, dict):
                return ProviderResult(self.name, "error", queried_at=queried_at, error={"code": "invalid_payload", "message": "Missing data object.", "retryable": False})
            return ProviderResult(self.name, "success", data={
                "ip_address": data.get("ipAddress"), "abuse_confidence_score": data.get("abuseConfidenceScore"),
                "total_reports": data.get("totalReports"), "num_distinct_users": data.get("numDistinctUsers"),
                "last_reported_at": data.get("lastReportedAt"), "country_code": data.get("countryCode"),
                "usage_type": data.get("usageType"), "isp": data.get("isp"), "domain": data.get("domain"),
                "is_whitelisted": data.get("isWhitelisted"), "reports": data.get("reports", []),
            }, queried_at=queried_at, source_updated_at=data.get("lastReportedAt"))
        except ProviderHTTPError as exc:
            status = "rate_limited" if exc.code == "rate_limited" else "error"
            return ProviderResult(self.name, status, queried_at=queried_at, error={"code": exc.code, "message": str(exc), "retryable": exc.retryable})
        except Timeout:
            return ProviderResult(self.name, "timeout", queried_at=queried_at, error={"code": "request_timeout", "message": "Provider request timed out.", "retryable": True})
        except RequestException:
            return ProviderResult(self.name, "error", queried_at=queried_at, error={"code": "network_error", "message": "Network request failed.", "retryable": True})
