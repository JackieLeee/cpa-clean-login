"""Structured detection observations (no policy side effects)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

ObservationKind = Literal["audio", "candy", "pelican", "siwc", "compare", "attestation"]
ObservationSource = Literal["manual", "health", "scheduled", "compare", "attestation"]


@dataclass
class Observation:
    """Single probe outcome before policy adoption."""

    cpa_name: str
    kind: ObservationKind
    source: ObservationSource
    record_id: str
    created_at: str
    model: str | None = None
    effort: str | None = None
    # Normalized payloads per kind
    audio_status: str | None = None
    audio_http_status: int | None = None
    audio_message: str | None = None
    candy_status: str | None = None  # correct | wrong | error
    candy_answer: int | None = None
    candy_expected: int | None = None
    pelican_status: str | None = None
    excerpt: str | None = None
    error: str | None = None
    duration_ms: int | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_eval_record(self) -> dict[str, Any]:
        """Serialize into eval_records.json row shape."""
        base: dict[str, Any] = {
            "id": self.record_id,
            "created_at": self.created_at,
            "source": self.source,
            "policy_adopted_at": None,
            "model": self.model,
            "effort": self.effort,
            "duration_ms": self.duration_ms,
        }
        if self.kind == "audio":
            base.update(
                {
                    "status": self.audio_status,
                    "http_status": self.audio_http_status,
                    "message": self.audio_message,
                }
            )
        elif self.kind == "candy":
            base.update(
                {
                    "status": self.candy_status,
                    "answer": self.candy_answer,
                    "expected": self.candy_expected,
                    "excerpt": self.excerpt,
                    "error": self.error,
                }
            )
        elif self.kind == "pelican":
            base.update(
                {
                    "status": self.pelican_status,
                    "variant": self.extra.get("variant"),
                    "error": self.error,
                }
            )
        elif self.kind == "compare":
            base.update(self.extra)
        elif self.kind == "attestation":
            base.update(self.extra)
        return base