from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any
import requests


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()

class Provider(ABC):
    name: str
    def __init__(self, timeout: float):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"Accept": "application/json", "User-Agent": "Threat-Intelligence-Tools/IP-Reputation-Analyzer/0.1.0"})

    @abstractmethod
    def lookup(self, ip: str):
        raise NotImplementedError

    def request_json(self, method: str, url: str, **kwargs: Any):
        response = self.session.request(method, url, timeout=(3.05, self.timeout), **kwargs)
        if response.status_code == 429:
            raise ProviderHTTPError("rate_limited", "Provider rate limit reached.", False)
        if response.status_code in (401, 403):
            raise ProviderHTTPError("authentication_error", "Provider rejected authentication/authorization.", False)
        if response.status_code >= 500:
            raise ProviderHTTPError("provider_unavailable", "Provider returned a server error.", True)
        if response.status_code >= 400:
            raise ProviderHTTPError("request_rejected", f"Provider returned HTTP {response.status_code}.", False)
        try:
            payload = response.json()
        except ValueError as exc:
            raise ProviderHTTPError("invalid_response", "Provider returned invalid JSON.", False) from exc
        if not isinstance(payload, (dict, list)):
            raise ProviderHTTPError("invalid_response", "Provider returned unexpected JSON type.", False)
        return response.status_code, payload

class ProviderHTTPError(Exception):
    def __init__(self, code: str, message: str, retryable: bool):
        super().__init__(message)
        self.code = code
        self.retryable = retryable
