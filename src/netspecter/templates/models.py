"""
NetSpecter Template & Rule Data Models.
Defines strongly-typed Pydantic schemas for Nuclei-style YAML vulnerability
and misconfiguration detection templates, matchers, extractors, and results.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from netspecter.core.models import RiskSeverity, WebFinding


class MatcherType(StrEnum):
    """Supported rule matcher algorithms."""

    WORD = "word"
    REGEX = "regex"
    STATUS = "status"
    BINARY = "binary"


class MatcherPart(StrEnum):
    """HTTP response component evaluated by matcher."""

    BODY = "body"
    HEADER = "header"
    ALL_HEADERS = "all_headers"
    STATUS = "status"
    RESPONSE = "response"


class MatcherCondition(StrEnum):
    """Boolean aggregation logic for matcher patterns."""

    AND = "and"
    OR = "or"


class ExtractorType(StrEnum):
    """Data extraction algorithms from HTTP responses."""

    REGEX = "regex"
    KVAL = "kval"
    JSON = "json"


class Matcher(BaseModel):
    """Individual assertion rule against an HTTP response component."""

    type: MatcherType = MatcherType.WORD
    part: MatcherPart = MatcherPart.BODY
    condition: MatcherCondition = MatcherCondition.OR
    words: list[str] = Field(default_factory=list)
    regex: list[str] = Field(default_factory=list)
    status: list[int] = Field(default_factory=list)
    negative: bool = False
    case_sensitive: bool = False
    encoding: str | None = None


class Extractor(BaseModel):
    """Rule to capture dynamic tokens, version numbers, or secrets from responses."""

    name: str
    type: ExtractorType = ExtractorType.REGEX
    part: MatcherPart = MatcherPart.BODY
    regex: list[str] = Field(default_factory=list)
    group: int = 1
    json_path: str | None = None


class HttpRequestStep(BaseModel):
    """Configures an HTTP request execution step in a template."""

    method: str = "GET"
    path: list[str] = Field(default_factory=list)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    matchers_condition: MatcherCondition = MatcherCondition.AND
    matchers: list[Matcher] = Field(default_factory=list)
    extractors: list[Extractor] = Field(default_factory=list)
    stop_at_first_match: bool = False
    follow_redirects: bool = True
    max_redirects: int = 5


class TemplateInfo(BaseModel):
    """Metadata describing a vulnerability audit template."""

    name: str
    author: str = "NetSpecter Community"
    severity: RiskSeverity = RiskSeverity.INFO
    description: str = ""
    reference: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    remediation: str | None = None
    cwe_id: str | None = None
    owasp_tag: str | None = None


class SecurityTemplate(BaseModel):
    """Declarative YAML security audit template definition."""

    id: str
    info: TemplateInfo
    http: list[HttpRequestStep] = Field(default_factory=list)
    file_path: str | None = None


class TemplateMatch(BaseModel):
    """Evidence and location of a successfully matched template."""

    template_id: str
    template_name: str
    severity: RiskSeverity
    matched_url: str
    matched_part: str
    matched_data: list[str] = Field(default_factory=list)
    extracted_data: dict[str, list[str]] = Field(default_factory=dict)
    step_index: int = 0
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))

    def to_web_finding(self, template: SecurityTemplate) -> WebFinding:
        """Convert template match to standard NetSpecter WebFinding."""
        evidence_lines = []
        if self.matched_data:
            evidence_lines.append(f"Matched Indicators: {', '.join(self.matched_data[:5])}")
        if self.extracted_data:
            extractions = [f"{k}={v}" for k, v in self.extracted_data.items()]
            evidence_lines.append(f"Extracted Elements: {', '.join(extractions)}")

        evidence = (
            " | ".join(evidence_lines) if evidence_lines else f"Matched at {self.matched_url}"
        )

        remediation = (
            template.info.remediation
            or "Restrict unauthenticated public access, remove exposed configuration/backup files, or apply security patches."
        )

        return WebFinding(
            id=str(uuid4())[:8],
            category="Template Vulnerability Match",
            title=f"[{template.id}] {template.info.name}",
            severity=template.info.severity,
            endpoint=self.matched_url,
            description=template.info.description
            or f"Vulnerability or security misconfiguration detected by template {template.id}.",
            evidence=evidence,
            remediation=remediation,
            owasp_tag=template.info.owasp_tag or "A05:2021-Security Misconfiguration",
            cwe_id=template.info.cwe_id or "CWE-200",
        )


class TemplateExecutionReport(BaseModel):
    """Aggregated results from executing security templates against a target."""

    target_url: str
    templates_loaded: int = 0
    templates_executed: int = 0
    matches: list[TemplateMatch] = Field(default_factory=list)
    duration_seconds: float = 0.0
    findings: list[WebFinding] = Field(default_factory=list)
    start_time: datetime = Field(default_factory=lambda: datetime.now(UTC))
    end_time: datetime = Field(default_factory=lambda: datetime.now(UTC))
