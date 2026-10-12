"""
NetSpecter HTTP/HTTPS MITM Proxy & Interceptor Data Models.
Defines strongly-typed schemas for proxy requests, responses, flows,
tampering rules, and session statistics.
"""

from __future__ import annotations

import base64
from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, Field


class ProxyHttpMethod(StrEnum):
    """Supported HTTP proxy methods."""

    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PATCH = "PATCH"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"
    CONNECT = "CONNECT"
    TRACE = "TRACE"


class ProxyRequest(BaseModel):
    """Represents an intercepted client HTTP or HTTPS request."""

    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    client_ip: str = "127.0.0.1"
    method: str = "GET"
    url: str
    scheme: str = "http"
    host: str
    port: int = 80
    path: str = "/"
    headers: dict[str, str] = Field(default_factory=dict)
    body: bytes = b""
    is_tls: bool = False
    is_modified: bool = False

    def text_body(self) -> str:
        """Decodes body as UTF-8 or returns hex representation on binary data."""
        if not self.body:
            return ""
        try:
            return self.body.decode("utf-8")
        except UnicodeDecodeError:
            return self.body.decode("latin-1", errors="replace")

    def raw_http_bytes(self) -> bytes:
        """Serializes request to RFC 7230 compliant wire format."""
        target_path = self.path if self.path else "/"
        lines = [f"{self.method} {target_path} HTTP/1.1"]
        for k, v in self.headers.items():
            lines.append(f"{k}: {v}")
        header_bytes = "\r\n".join(lines).encode("utf-8") + b"\r\n\r\n"
        return header_bytes + self.body

    def to_curl(self) -> str:
        """Generates equivalent reproduction cURL command."""
        cmd = ["curl", "-s", "-k", "-X", self.method, f"'{self.url}'"]
        for k, v in self.headers.items():
            if k.lower() not in ("host", "content-length"):
                cmd.extend(["-H", f"'{k}: {v}'"])
        if self.body:
            body_text = self.text_body()
            if len(body_text) < 512 and all(c.isprintable() or c in "\r\n\t" for c in body_text):
                cmd.extend(["--data-raw", f"'{body_text}'"])
            else:
                b64_body = base64.b64encode(self.body).decode("ascii")
                cmd.append(f"# Base64 body: {b64_body}")
        return " ".join(cmd)


class ProxyResponse(BaseModel):
    """Represents an intercepted upstream HTTP or HTTPS response."""

    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    request_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    status_code: int = 200
    reason: str = "OK"
    headers: dict[str, str] = Field(default_factory=dict)
    body: bytes = b""
    duration_ms: float = 0.0
    is_tls: bool = False
    is_modified: bool = False

    def text_body(self) -> str:
        """Decodes body as UTF-8 or returns fallback text."""
        if not self.body:
            return ""
        try:
            return self.body.decode("utf-8")
        except UnicodeDecodeError:
            return self.body.decode("latin-1", errors="replace")

    def raw_http_bytes(self) -> bytes:
        """Serializes response to RFC 7230 compliant wire format."""
        lines = [f"HTTP/1.1 {self.status_code} {self.reason}"]
        for k, v in self.headers.items():
            lines.append(f"{k}: {v}")
        header_bytes = "\r\n".join(lines).encode("utf-8") + b"\r\n\r\n"
        return header_bytes + self.body


class ProxyFlow(BaseModel):
    """Unified flow combining paired request and response."""

    id: str = Field(default_factory=lambda: uuid4().hex[:12])
    request: ProxyRequest
    response: ProxyResponse | None = None
    tags: list[str] = Field(default_factory=list)
    notes: str = ""
    is_tampered: bool = False

    @property
    def status_code(self) -> int | None:
        return self.response.status_code if self.response else None

    @property
    def url(self) -> str:
        return self.request.url

    @property
    def method(self) -> str:
        return self.request.method

    @property
    def duration_ms(self) -> float:
        return self.response.duration_ms if self.response else 0.0


class TamperPhase(StrEnum):
    """Phase in which tampering rule triggers."""

    REQUEST = "request"
    RESPONSE = "response"


class TamperAction(StrEnum):
    """Action executed when tampering condition matches."""

    INJECT_HEADER = "inject_header"
    REMOVE_HEADER = "remove_header"
    MODIFY_HEADER = "modify_header"
    REPLACE_BODY = "replace_body"
    REGEX_REPLACE = "regex_replace"
    DROP = "drop"
    INTERCEPT_MANUAL = "intercept_manual"


class TamperRule(BaseModel):
    """Declarative packet modification or interception rule."""

    id: str = Field(default_factory=lambda: uuid4().hex[:8])
    name: str
    enabled: bool = True
    phase: TamperPhase = TamperPhase.REQUEST
    action: TamperAction
    url_pattern: str | None = None  # Regex match against full URL
    method: str | None = None  # Exact method or None for any
    header_name: str | None = None
    header_value: str | None = None
    search_pattern: str | None = None  # Text or Regex to match in body
    replace_value: str | None = None  # Replacement string


class InterceptDecision(StrEnum):
    """User or automation decision for a paused request/response."""

    FORWARD = "forward"
    DROP = "drop"
    EDIT_AND_FORWARD = "edit_and_forward"


class ProxySessionStats(BaseModel):
    """Runtime telemetry for the proxy engine."""

    requests_total: int = 0
    responses_total: int = 0
    bytes_received: int = 0
    bytes_sent: int = 0
    active_connections: int = 0
    tampered_flows: int = 0
    intercepted_queue_size: int = 0
    uptime_seconds: float = 0.0
