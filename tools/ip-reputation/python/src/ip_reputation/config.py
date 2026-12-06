import os
from dataclasses import dataclass

@dataclass(frozen=True)
class Settings:
    mode: str
    abuseipdb_api_key: str | None
    threatfox_auth_key: str | None
    otx_api_key: str | None
    timeout: float
    max_age_days: int

    @classmethod
    def from_env(cls):
        return cls(
            mode=os.getenv("IPREP_MODE", "personal_lab").strip().lower(),
            abuseipdb_api_key=os.getenv("ABUSEIPDB_API_KEY"),
            threatfox_auth_key=os.getenv("THREATFOX_AUTH_KEY"),
            otx_api_key=os.getenv("OTX_API_KEY"),
            timeout=float(os.getenv("IPREP_TIMEOUT", "8")),
            max_age_days=int(os.getenv("ABUSEIPDB_MAX_AGE_DAYS", "30")),
        )

    def validate(self):
        if self.mode not in {"personal_lab", "corporate"}:
            raise ValueError("IPREP_MODE must be personal_lab or corporate.")
        if not 1 <= self.timeout <= 60:
            raise ValueError("IPREP_TIMEOUT must be between 1 and 60 seconds.")
        if not 1 <= self.max_age_days <= 365:
            raise ValueError("ABUSEIPDB_MAX_AGE_DAYS must be between 1 and 365.")
