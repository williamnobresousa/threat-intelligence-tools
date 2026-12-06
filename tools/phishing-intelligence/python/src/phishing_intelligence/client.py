from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import requests


API_URL = "https://api.phishstats.info/api/phishing"
USER_AGENT = "threat-intelligence-tools/phishing-intelligence/0.1.0"


class PhishStatsError(RuntimeError):
    def __init__(self, message: str, status: str = "error") -> None:
        super().__init__(message)
        self.status = status


class PhishStatsClient:
    def __init__(
        self,
        api_key: str | None = None,
        timeout: float = 15.0,
        session: requests.Session | None = None,
    ) -> None:
        self.api_key = api_key
        self.timeout = timeout
        self.session = session or requests.Session()

    def lookup(self, indicator_type: str, indicator: str, size: int = 20) -> dict[str, Any]:
        field_by_type = {"domain": "domain", "ip": "ip", "url": "url"}
        if indicator_type not in field_by_type:
            raise ValueError("Unsupported indicator type.")
        if not 1 <= size <= 100:
            raise ValueError("size must be between 1 and 100.")

        field = field_by_type[indicator_type]
        params = {
            "_where": f"({field},eq,{indicator})",
            "_sort": "-date",
            "_p": 0,
            "_size": size,
        }
        headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
        if self.api_key:
            headers["X-API-Key"] = self.api_key

        retrieved_at = datetime.now(timezone.utc).isoformat()
        try:
            response = self.session.get(
                API_URL,
                params=params,
                headers=headers,
                timeout=self.timeout,
            )
        except requests.Timeout as exc:
            raise PhishStatsError("PhishStats request timed out.") from exc
        except requests.RequestException as exc:
            raise PhishStatsError(f"PhishStats network error: {exc.__class__.__name__}.") from exc

        if response.status_code == 429:
            raise PhishStatsError("PhishStats rate limit reached (HTTP 429). No automatic retry was attempted.", "rate_limited")
        if response.status_code in (401, 403):
            raise PhishStatsError(f"PhishStats rejected the request (HTTP {response.status_code}); check API key and access.", "error")
        if response.status_code == 404:
            raise PhishStatsError("PhishStats endpoint or resource was not found (HTTP 404).", "error")
        if response.status_code >= 500:
            raise PhishStatsError(f"PhishStats service error (HTTP {response.status_code}).", "error")
        if not response.ok:
            raise PhishStatsError(f"PhishStats returned HTTP {response.status_code}.", "error")

        try:
            records = response.json()
        except ValueError as exc:
            raise PhishStatsError("PhishStats returned invalid JSON.") from exc
        if not isinstance(records, list) or any(not isinstance(item, dict) for item in records):
            raise PhishStatsError("Unexpected API response: expected a JSON array of records.")

        status = "success" if records else "no_match"
        return {
            "tool": "phishing-intelligence",
            "tool_version": "0.1.0",
            "source": "PhishStats",
            "source_url": API_URL,
            "retrieved_at": retrieved_at,
            "query": {"indicator_type": indicator_type, "indicator": indicator},
            "status": status,
            "summary": {"record_count": len(records)},
            "records": records,
            "limitations": [
                "A no_match result does not establish that the indicator is benign.",
                "PhishStats records and scores require contextual validation.",
                "The source feed is refreshed approximately every 90 minutes.",
            ],
        }
