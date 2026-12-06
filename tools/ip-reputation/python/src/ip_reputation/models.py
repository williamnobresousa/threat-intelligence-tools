from dataclasses import asdict, dataclass, field
from typing import Any, Literal

ProviderStatus = Literal["success", "no_match", "not_applicable", "not_configured", "rate_limited", "timeout", "error"]

@dataclass
class ProviderResult:
    name: str
    status: ProviderStatus
    data: dict[str, Any] | list[Any] | None = None
    queried_at: str | None = None
    source_updated_at: str | None = None
    error: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

@dataclass
class ScanResult:
    indicator: dict[str, Any]
    started_at: str
    completed_at: str
    providers: list[ProviderResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "tool": "ip-reputation",
            "indicator": self.indicator,
            "scan": {"started_at": self.started_at, "completed_at": self.completed_at},
            "providers": [item.to_dict() for item in self.providers],
            "assessment": {
                "classification": "insufficient_evidence",
                "confidence": "low",
                "evidence_count": sum(1 for item in self.providers if item.status == "success" and item.data),
                "summary": "Provider evidence is presented separately. No universal reputation verdict is produced.",
            },
        }
