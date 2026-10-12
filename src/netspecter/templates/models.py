"""
NetSpecter Template & Rule Data Models.
Defines strongly-typed Pydantic schemas for Nuclei-style YAML vulnerability
and misconfiguration detection templates, matchers, extractors, and results.
Provides complete backwards and forward compatibility with standard Nuclei templates.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field, model_validator

from netspecter.core.models import RiskSeverity, WebFinding


class MatcherType(StrEnum):
    """Supported rule matcher algorithms."""

    WORD = "word"
    REGEX = "regex"
    STATUS = "status"
    BINARY = "binary"
    DSL = "dsl"


class MatcherPart(StrEnum):
    """HTTP response component evaluated by matcher."""

    BODY = "body"
    HEADER = "header"
    ALL_HEADERS = "all_headers"
    STATUS = "status"
    RESPONSE = "response"
    INTERACTSH_PROTOCOL = "interactsh_protocol"
    INTERACTSH_REQUEST = "interactsh_request"


class MatcherCondition(StrEnum):
    """Boolean aggregation logic for matcher patterns."""

    AND = "and"
    OR = "or"


class ExtractorType(StrEnum):
    """Data extraction algorithms from HTTP responses."""

    REGEX = "regex"
    KVAL = "kval"
    JSON = "json"
    DSL = "dsl"


class Matcher(BaseModel):
    """Individual assertion rule against an HTTP response component."""

    type: MatcherType = MatcherType.WORD
    part: MatcherPart = MatcherPart.BODY
    condition: MatcherCondition = MatcherCondition.OR
    words: list[str] = Field(default_factory=list)
    regex: list[str] = Field(default_factory=list)
    status: list[int] = Field(default_factory=list)
    dsl: list[str] = Field(default_factory=list)
    negative: bool = False
    case_sensitive: bool = False
    encoding: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _normalize_matcher(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        d = dict(data)

        # Case sensitivity aliases from Nuclei YAML
        if "case-insensitive" in d:
            d["case_sensitive"] = not bool(d.pop("case-insensitive"))
        elif "case-sensitive" in d:
            d["case_sensitive"] = bool(d.pop("case-sensitive"))

        # Words aliases: word vs words, single string vs list
        if "word" in d and "words" not in d:
            val = d.pop("word")
            d["words"] = [val] if isinstance(val, str) else list(val)
        elif "words" in d:
            if isinstance(d["words"], str):
                d["words"] = [d["words"]]
            elif isinstance(d["words"], (list, tuple)):
                d["words"] = [str(w) for w in d["words"]]

        # Regex aliases: single string vs list
        if "regex" in d:
            if isinstance(d["regex"], str):
                d["regex"] = [d["regex"]]
            elif isinstance(d["regex"], (list, tuple)):
                d["regex"] = [str(r) for r in d["regex"]]

        # Status aliases: int vs list of ints
        if "status" in d:
            if isinstance(d["status"], (int, str)):
                try:
                    d["status"] = [int(d["status"])]
                except ValueError:
                    pass
            elif isinstance(d["status"], (list, tuple)):
                cleaned: list[int] = []
                for s in d["status"]:
                    try:
                        cleaned.append(int(s))
                    except ValueError:
                        pass
                d["status"] = cleaned

        # DSL aliases: single string vs list
        if "dsl" in d:
            if isinstance(d["dsl"], str):
                d["dsl"] = [d["dsl"]]
            elif isinstance(d["dsl"], (list, tuple)):
                d["dsl"] = [str(item) for item in d["dsl"]]

        # Part normalization
        if "part" in d and isinstance(d["part"], str):
            p = d["part"].lower().strip()
            if p in ("all_headers", "all-headers", "headers"):
                d["part"] = MatcherPart.ALL_HEADERS
            elif p in ("header", "headers"):
                d["part"] = MatcherPart.HEADER
            elif p in ("body", "status", "response", "interactsh_protocol", "interactsh_request"):
                d["part"] = MatcherPart(p)

        # Condition normalization
        if "condition" in d and isinstance(d["condition"], str):
            d["condition"] = d["condition"].lower().strip()

        return d


class Extractor(BaseModel):
    """Rule to capture dynamic tokens, version numbers, or secrets from responses."""

    name: str
    type: ExtractorType = ExtractorType.REGEX
    part: MatcherPart = MatcherPart.BODY
    regex: list[str] = Field(default_factory=list)
    group: int = 1
    json_path: str | None = None
    dsl: list[str] = Field(default_factory=list)
    internal: bool = False
    export_as: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _normalize_extractor(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        d = dict(data)
        if "regex" in d and isinstance(d["regex"], str):
            d["regex"] = [d["regex"]]
        if "json-path" in d and "json_path" not in d:
            d["json_path"] = d.pop("json-path")
        if "export-as" in d and "export_as" not in d:
            d["export_as"] = d.pop("export-as")
        return d


class HttpRequestStep(BaseModel):
    """Configures an HTTP request execution step in a template."""

    method: str = "GET"
    path: list[str] = Field(default_factory=list)
    raw: list[str] = Field(default_factory=list)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = None
    matchers_condition: MatcherCondition = MatcherCondition.AND
    matchers: list[Matcher] = Field(default_factory=list)
    extractors: list[Extractor] = Field(default_factory=list)
    stop_at_first_match: bool = False
    follow_redirects: bool = True
    max_redirects: int = 5
    cookie_reuse: bool = False
    internal: bool = False
    payloads: dict[str, list[str]] = Field(default_factory=dict)
    attack: str = "sniper"

    @model_validator(mode="before")
    @classmethod
    def _normalize_step(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        d = dict(data)

        # Path / Paths alias
        if "paths" in d and "path" not in d:
            d["path"] = d.pop("paths")
        if "path" in d:
            if isinstance(d["path"], str):
                d["path"] = [d["path"]]
            elif isinstance(d["path"], (list, tuple)):
                d["path"] = [str(p) for p in d["path"]]

        # Raw requests alias
        if "raw" in d:
            if isinstance(d["raw"], str):
                d["raw"] = [d["raw"]]
            elif isinstance(d["raw"], (list, tuple)):
                d["raw"] = [str(r) for r in d["raw"]]

            # If path was not explicitly set, extract default paths from raw requests
            if "path" not in d or not d["path"]:
                extracted_paths: list[str] = []
                for r in d["raw"]:
                    first_line = str(r).strip().splitlines()[0] if str(r).strip() else ""
                    parts = first_line.split()
                    if len(parts) >= 2:
                        extracted_paths.append(parts[1])
                    else:
                        extracted_paths.append("/")
                d["path"] = extracted_paths

        # Hyphenated aliases from Nuclei YAML
        if "matchers-condition" in d and "matchers_condition" not in d:
            d["matchers_condition"] = d.pop("matchers-condition")
        if "stop-at-first-match" in d and "stop_at_first_match" not in d:
            d["stop_at_first_match"] = d.pop("stop-at-first-match")
        if "follow-redirects" in d and "follow_redirects" not in d:
            d["follow_redirects"] = d.pop("follow-redirects")
        if "max-redirects" in d and "max_redirects" not in d:
            d["max_redirects"] = d.pop("max-redirects")
        if "cookie-reuse" in d and "cookie_reuse" not in d:
            d["cookie_reuse"] = d.pop("cookie-reuse")

        return d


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

    @model_validator(mode="before")
    @classmethod
    def _normalize_info(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        d = dict(data)

        # Severity normalizer (case-insensitive: critical, high, etc.)
        if "severity" in d:
            sev_str = str(d["severity"]).strip().upper()
            if sev_str in RiskSeverity.__members__:
                d["severity"] = RiskSeverity[sev_str]
            elif sev_str == "UNKNOWN":
                d["severity"] = RiskSeverity.INFO
            else:
                d["severity"] = RiskSeverity.INFO

        # Tags normalizer (comma-separated string or list)
        if "tags" in d:
            if isinstance(d["tags"], str):
                d["tags"] = [t.strip() for t in d["tags"].split(",") if t.strip()]
            elif isinstance(d["tags"], (list, tuple)):
                d["tags"] = [str(t).strip() for t in d["tags"] if str(t).strip()]

        # References normalizer
        if "references" in d and "reference" not in d:
            d["reference"] = d.pop("references")
        if "reference" in d:
            if isinstance(d["reference"], str):
                d["reference"] = [d["reference"]]
            elif isinstance(d["reference"], (list, tuple)):
                d["reference"] = [str(r) for r in d["reference"] if str(r).strip()]

        # Classification normalizer (standard Nuclei CVE metadata)
        if "classification" in d and isinstance(d["classification"], dict):
            clf = d["classification"]
            if "cwe-id" in clf and not d.get("cwe_id"):
                cwe_val = clf["cwe-id"]
                d["cwe_id"] = ", ".join(cwe_val) if isinstance(cwe_val, list) else str(cwe_val)
            if "cve-id" in clf:
                cve_val = clf["cve-id"]
                cve_str = ", ".join(cve_val) if isinstance(cve_val, list) else str(cve_val)
                d.setdefault("metadata", {})["cve_id"] = cve_str
            if "cvss-score" in clf:
                d.setdefault("metadata", {})["cvss_score"] = clf["cvss-score"]
            if "cvss-metrics" in clf:
                d.setdefault("metadata", {})["cvss_metrics"] = clf["cvss-metrics"]

        return d


class SecurityTemplate(BaseModel):
    """Declarative YAML security audit template definition."""

    id: str
    info: TemplateInfo
    http: list[HttpRequestStep] = Field(default_factory=list)
    flow: str | None = None
    file_path: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _normalize_template(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        d = dict(data)

        # Support 'requests:' as alias for 'http:' (standard in Nuclei templates)
        if "requests" in d and "http" not in d:
            d["http"] = d.pop("requests")

        return d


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
            or "Restrict unauthenticated public access, apply vendor security patches, or update affected dependencies."
        )

        cve_tag = template.info.metadata.get("cve_id")
        title_prefix = f"[{cve_tag}] " if cve_tag else f"[{template.id}] "

        return WebFinding(
            id=str(uuid4())[:8],
            category="Template Vulnerability Match",
            title=f"{title_prefix}{template.info.name}",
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
