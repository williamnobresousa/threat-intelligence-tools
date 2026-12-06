from datetime import datetime, timezone
from typing import Any
import requests

from .validation import normalize_domain

CRT_SH_URL = "https://crt.sh/"
USER_AGENT = "Threat-Intelligence-Tools/Domain-Discovery/0.1.0"

class CRTShError(RuntimeError):
    pass

def _parse_timestamp(value: str | None):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except (TypeError, ValueError):
        return None

def extract_names(name_value: str) -> list[str]:
    names: set[str] = set()
    for raw in name_value.splitlines():
        name = raw.strip().rstrip(".").lower()
        if not name:
            continue
        if name.startswith("*."):
            name = name[2:]
        try:
            normalized = name.encode("idna").decode("ascii").lower()
        except UnicodeError:
            continue
        names.add(normalized)
    return sorted(names)

class CRTShClient:
    def __init__(self, timeout: float = 20.0, session: requests.Session | None = None):
        self.timeout = timeout
        self.session = session or requests.Session()
        self.session.headers.update({"Accept": "application/json", "User-Agent": USER_AGENT})

    def search(self, domain: str, include_expired: bool = False) -> dict[str, Any]:
        normalized_domain = normalize_domain(domain)
        params = {
            "q": f"%.{normalized_domain}",
            "output": "json",
            "deduplicate": "Y",
        }
        if not include_expired:
            params["exclude"] = "expired"
        queried_at = datetime.now(timezone.utc).isoformat()
        try:
            response = self.session.get(CRT_SH_URL, params=params, timeout=(4, self.timeout))
        except requests.Timeout as exc:
            raise CRTShError("crt.sh request timed out.") from exc
        except requests.RequestException as exc:
            raise CRTShError("Network error while querying crt.sh.") from exc
        if response.status_code == 429:
            raise CRTShError("crt.sh rate-limited the request. Wait before trying again.")
        if response.status_code >= 500:
            raise CRTShError(f"crt.sh is temporarily unavailable (HTTP {response.status_code}).")
        if response.status_code >= 400:
            raise CRTShError(f"crt.sh rejected the request (HTTP {response.status_code}).")
        try:
            payload = response.json()
        except ValueError as exc:
            raise CRTShError("crt.sh returned invalid JSON; the service may be overloaded.") from exc
        if not isinstance(payload, list):
            raise CRTShError("crt.sh returned an unexpected JSON structure.")

        certificates = []
        discovered_names: set[str] = set()
        for item in payload:
            if not isinstance(item, dict):
                continue
            names = extract_names(str(item.get("name_value") or ""))
            discovered_names.update(names)
            certificates.append({
                "id": item.get("id"),
                "common_name": item.get("common_name"),
                "names": names,
                "issuer_name": item.get("issuer_name"),
                "not_before": item.get("not_before"),
                "not_after": item.get("not_after"),
                "entry_timestamp": item.get("entry_timestamp") or item.get("min_entry_timestamp"),
                "serial_number": item.get("serial_number"),
            })
        return {
            "schema_version": "1.0",
            "tool": "domain-discovery",
            "source": "crt.sh",
            "query": {"domain": normalized_domain, "include_expired": include_expired},
            "scan": {"queried_at": queried_at},
            "summary": {
                "certificate_count": len(certificates),
                "unique_name_count": len(discovered_names),
            },
            "domains": sorted(discovered_names),
            "certificates": certificates,
            "limitations": [
                "Certificate Transparency observations do not prove current DNS resolution or service availability.",
                "A certificate name does not prove current ownership or maliciousness.",
                "crt.sh is a public service without a stable, formally versioned API contract; large searches may be slow or unavailable.",
            ],
        }
