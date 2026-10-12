"""
NetSpecter Deep Protocol Probe Data Models.
Defines structured representations for protocol probe results, version signatures,
service metadata, and security telemetry.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class ProbeResult(BaseModel):
    """Structured telemetry returned by an individual protocol analyzer."""

    model_config = {"extra": "allow"}

    matched: bool = False
    service_name: str = "unknown"
    product: str | None = None
    version: str | None = None
    extra_info: str | None = None
    banner: str | None = None
    cpe: str | None = None
    ssl_enabled: bool = False
    os_family: str | None = None
    device_type: str | None = None
    tls_cert_subject: str | None = None
    tls_cert_issuer: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    cves: list[str] = Field(default_factory=list)
    confidence: float = 1.0
