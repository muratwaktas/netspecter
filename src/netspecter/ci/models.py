"""
NetSpecter CI/CD Security Quality Gate Data Models.
Defines strongly-typed schemas for gate policies, violations, evaluation outcomes,
and differential scan baselines.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from netspecter.ci.context import CIContext, detect_ci_context
from netspecter.core.models import RiskSeverity


class GateStatus(StrEnum):
    """Overall status of a security quality gate evaluation."""

    PASSED = "PASSED"
    FAILED = "FAILED"
    WARNING = "WARNING"


class PipelineAction(StrEnum):
    """Action that the CI/CD pipeline should take based on gate results."""

    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"


# TLS letter grade ordering from strongest to weakest
TLS_GRADE_ORDER: dict[str, int] = {
    "A+": 6,
    "A": 5,
    "B": 4,
    "C": 3,
    "D": 2,
    "F": 1,
}


class GatePolicy(BaseModel):
    """Declarative security quality gate thresholds and compliance rules."""

    name: str = "Default Security Gate"
    description: str = "Strict enterprise security baseline policy"

    # Severity-based thresholds (maximum permitted count, -1 or None = unlimited)
    max_critical: int = 0
    max_high: int = 0
    max_medium: int = 10
    max_low: int | None = None

    # Threshold severities (convenience configurations)
    fail_on_severity: RiskSeverity = RiskSeverity.HIGH
    warn_on_severity: RiskSeverity = RiskSeverity.MEDIUM

    @field_validator("fail_on_severity", "warn_on_severity", mode="before")
    @classmethod
    def normalize_severity(cls, v: Any) -> Any:
        if isinstance(v, str):
            return v.upper()
        return v

    # Cryptographic & TLS requirements
    min_tls_grade: str | None = "A"
    fail_on_expired_cert: bool = True
    fail_on_weak_ciphers: bool = True
    block_on_broken_tls: bool = True
    block_on_cleartext_traffic: bool = True

    # Vulnerability classifications
    fail_on_cwe: list[str] = Field(default_factory=list)  # e.g. ["CWE-89", "CWE-79", "CWE-798"]
    fail_on_owasp: list[str] = Field(default_factory=list)  # e.g. ["A01:2021", "A03:2021"]
    fail_on_secrets: bool = True
    block_on_secrets: bool = True

    # Aliases for flexibility
    prohibited_cwe_ids: list[str] = Field(default_factory=list)
    prohibited_ports: list[int] = Field(default_factory=list)

    # Infrastructure & Network
    fail_on_unauthorized_ports: list[int] = Field(default_factory=list)  # e.g. [21, 23, 3389]

    # Differential baseline options
    differential_mode: bool = False
    only_break_on_new_findings: bool = False

    # Allowlisting (suppression)
    allowlist_finding_ids: list[str] = Field(default_factory=list)
    allowlist_cwe: list[str] = Field(default_factory=list)
    allowlist_endpoints: list[str] = Field(default_factory=list)

    # Strict mode: treats any warning or medium severity as failure
    strict_mode: bool = False

    def model_post_init(self, __context: Any) -> None:
        """Synchronize alias attributes if provided."""
        if self.prohibited_cwe_ids:
            for cwe in self.prohibited_cwe_ids:
                if cwe not in self.fail_on_cwe:
                    self.fail_on_cwe.append(cwe)
        if self.prohibited_ports:
            for port in self.prohibited_ports:
                if port not in self.fail_on_unauthorized_ports:
                    self.fail_on_unauthorized_ports.append(port)
        if not self.block_on_secrets:
            self.fail_on_secrets = False
        if self.only_break_on_new_findings:
            self.differential_mode = True

    def is_tls_grade_acceptable(self, actual_grade: str | None) -> bool:
        """Verifies if the discovered TLS grade satisfies the policy requirement."""
        if not self.min_tls_grade or not actual_grade:
            return True
        required_weight = TLS_GRADE_ORDER.get(self.min_tls_grade.upper(), 5)
        actual_weight = TLS_GRADE_ORDER.get(actual_grade.upper(), 1)
        return actual_weight >= required_weight

    @classmethod
    def from_yaml(cls, yaml_content: str) -> GatePolicy:
        """Deserializes a YAML policy definition into a GatePolicy instance."""
        data = yaml.safe_load(yaml_content) or {}
        if "gate" in data and isinstance(data["gate"], dict):
            data = data["gate"]
        return cls.model_validate(data)

    def to_yaml(self) -> str:
        """Serializes the gate policy to clean YAML format."""
        return yaml.dump(self.model_dump(mode="json"), sort_keys=False, default_flow_style=False)


class PolicyViolation(BaseModel):
    """Specific security threshold or rule violation flagged during gate evaluation."""

    model_config = ConfigDict(extra="allow")

    rule_name: str = ""
    rule: str | None = None
    severity: RiskSeverity = RiskSeverity.HIGH
    message: str = ""
    finding_ref: str | None = None
    cwe_id: str | None = None
    endpoint: str | None = None
    remediation: str | None = None

    def __init__(
        self,
        rule_name: str = "",
        rule: str | None = None,
        severity: RiskSeverity = RiskSeverity.HIGH,
        message: str = "",
        finding_ref: str | None = None,
        cwe_id: str | None = None,
        endpoint: str | None = None,
        remediation: str | None = None,
        **data: Any,
    ) -> None:
        if rule_name and not rule:
            rule = rule_name
        elif rule and not rule_name:
            rule_name = rule
        super().__init__(
            rule_name=rule_name,
            rule=rule,
            severity=severity,
            message=message,
            finding_ref=finding_ref,
            cwe_id=cwe_id,
            endpoint=endpoint,
            remediation=remediation,
            **data,
        )

    @model_validator(mode="before")
    @classmethod
    def normalize_rule(cls, data: Any) -> Any:
        if isinstance(data, dict):
            data = dict(data)
            if "rule" in data and not data.get("rule_name"):
                data["rule_name"] = data["rule"]
            if "rule_name" in data and not data.get("rule"):
                data["rule"] = data["rule_name"]
        return data


# Alias for backward compatibility and test convenience
GateViolation = PolicyViolation


class GateEvaluationResult(BaseModel):
    """Final outcome and structured metrics of security gate evaluation."""

    model_config = ConfigDict(extra="allow")

    status: GateStatus = GateStatus.PASSED
    passed: bool = True
    exit_code: int = 0

    def __init__(
        self,
        status: GateStatus = GateStatus.PASSED,
        passed: bool = True,
        exit_code: int = 0,
        action: PipelineAction | str | None = None,
        **data: Any,
    ) -> None:
        if action is not None:
            if action == PipelineAction.FAIL or action == "fail":
                passed = False
                status = GateStatus.FAILED
            elif action == PipelineAction.WARN or action == "warn":
                status = GateStatus.WARNING
        super().__init__(
            status=status,
            passed=passed,
            exit_code=exit_code,
            **data,
        )

    @model_validator(mode="before")
    @classmethod
    def handle_legacy_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            data = dict(data)
            action = data.pop("action", None)
            if action:
                if action == PipelineAction.FAIL or action == "fail":
                    data.setdefault("passed", False)
                    data.setdefault("status", GateStatus.FAILED)
                elif action == PipelineAction.WARN or action == "warn":
                    data.setdefault("status", GateStatus.WARNING)
        return data

    total_findings: int = 0

    # Severity counts
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0

    violations: list[PolicyViolation] = Field(default_factory=list)
    summary: str = ""
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    policy_applied: GatePolicy = Field(default_factory=GatePolicy)
    ci_context: CIContext = Field(default_factory=detect_ci_context)

    # Optional CI context metadata
    ci_provider: str | None = None
    commit_sha: str | None = None
    branch: str | None = None
    pr_number: int | None = None

    # Differential comparison metrics (new vs baseline)
    is_differential: bool = False
    new_findings_count: int = 0
    resolved_findings_count: int = 0
    existing_findings_count: int = 0

    @property
    def action(self) -> PipelineAction:
        """Determine pipeline action based on gate evaluation status."""
        if self.status == GateStatus.FAILED or not self.passed:
            return PipelineAction.FAIL
        if self.status == GateStatus.WARNING:
            return PipelineAction.WARN
        return PipelineAction.PASS

    @property
    def policy(self) -> GatePolicy:
        """Alias for policy_applied."""
        return self.policy_applied

    @property
    def baseline_findings_count(self) -> int:
        """Total existing findings recorded from baseline."""
        return self.existing_findings_count

    def add_violation(
        self,
        rule_name: str,
        severity: RiskSeverity,
        message: str,
        finding_ref: str | None = None,
        cwe_id: str | None = None,
        endpoint: str | None = None,
        remediation: str | None = None,
    ) -> None:
        """Appends a rule violation and updates the gate status."""
        self.violations.append(
            PolicyViolation(
                rule_name=rule_name,
                rule=rule_name,
                severity=severity,
                message=message,
                finding_ref=finding_ref,
                cwe_id=cwe_id,
                endpoint=endpoint,
                remediation=remediation,
            )
        )
        if (
            severity in (RiskSeverity.CRITICAL, RiskSeverity.HIGH)
            or self.policy_applied.strict_mode
        ):
            self.status = GateStatus.FAILED
            self.passed = False
            self.exit_code = 1
        elif self.status != GateStatus.FAILED:
            self.status = GateStatus.WARNING
            self.passed = True
            self.exit_code = 0

    def finalize(self) -> None:
        """Calculates final status, exit code, and summary message."""
        if any(v.severity in (RiskSeverity.CRITICAL, RiskSeverity.HIGH) for v in self.violations):
            self.status = GateStatus.FAILED
            self.passed = False
            self.exit_code = 1
        elif self.policy_applied.strict_mode and self.violations:
            self.status = GateStatus.FAILED
            self.passed = False
            self.exit_code = 1
        elif self.violations:
            self.status = GateStatus.WARNING
            self.passed = True
            self.exit_code = 0
        else:
            self.status = GateStatus.PASSED
            self.passed = True
            self.exit_code = 0

        v_count = len(self.violations)
        if self.passed:
            self.summary = f"Security Gate PASSED. Found {self.total_findings} findings ({v_count} non-blocking warnings)."
        else:
            self.summary = (
                f"Security Gate FAILED. {v_count} policy violation(s) exceeded security thresholds."
            )
