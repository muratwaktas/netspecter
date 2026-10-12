"""
NetSpecter Active Secret Verification Models.
Defines strongly-typed Pydantic v2 data representations for live credential verification,
identity attribution, granted scopes, and non-destructive canary test results.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class VerificationStatus(StrEnum):
    """Status outcome of active live credential verification."""

    VALID = "valid"
    INVALID = "invalid"
    REVOKED = "revoked"
    RATE_LIMITED = "rate_limited"
    UNVERIFIABLE = "unverifiable"
    ERROR = "error"

    @property
    def badge(self) -> str:
        """Formatted human-readable badge representation."""
        badges = {
            VerificationStatus.VALID: "✔ VALID (LIVE)",
            VerificationStatus.INVALID: "✘ INVALID",
            VerificationStatus.REVOKED: "✘ REVOKED",
            VerificationStatus.RATE_LIMITED: "⏳ RATE LIMITED",
            VerificationStatus.UNVERIFIABLE: "❓ UNVERIFIABLE",
            VerificationStatus.ERROR: "⚠ ERROR",
        }
        return badges.get(self, self.value.upper())

    @property
    def color(self) -> str:
        """Rich console style color."""
        colors = {
            VerificationStatus.VALID: "bold green",
            VerificationStatus.INVALID: "dim red",
            VerificationStatus.REVOKED: "red",
            VerificationStatus.RATE_LIMITED: "yellow",
            VerificationStatus.UNVERIFIABLE: "dim cyan",
            VerificationStatus.ERROR: "magenta",
        }
        return colors.get(self, "white")


class VerificationResult(BaseModel):
    """Comprehensive telemetry and identity payload produced by active credential verification."""

    model_config = {"extra": "allow"}

    status: VerificationStatus
    provider: str
    account_id: str | None = None
    identity: str | None = None
    scopes: list[str] = Field(default_factory=list)
    organization: str | None = None
    response_time_ms: float = 0.0
    raw_metadata: dict[str, Any] = Field(default_factory=dict)
    error_message: str | None = None

    @property
    def is_valid(self) -> bool:
        """Whether the credential is confirmed active and operational."""
        return self.status == VerificationStatus.VALID

    def summary_line(self) -> str:
        """Compact single-line audit summary of verification outcome."""
        parts = [f"[{self.status.value.upper()}] {self.provider}"]
        if self.identity:
            parts.append(f"Identity: {self.identity}")
        if self.account_id:
            parts.append(f"Account: {self.account_id}")
        if self.scopes:
            parts.append(f"Scopes: [{', '.join(self.scopes)}]")
        if self.organization:
            parts.append(f"Org: {self.organization}")
        if self.response_time_ms > 0:
            parts.append(f"({self.response_time_ms:.1f}ms)")
        return " | ".join(parts)
