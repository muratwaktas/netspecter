"""
NetSpecter Security Quality Gate Evaluator.
Executes declarative policy evaluation against scan reports, comparing findings against
defined thresholds, prohibited CWEs, TLS grades, open ports, and differential baselines.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from netspecter.ci.context import detect_ci_context
from netspecter.ci.models import (
    GateEvaluationResult,
    GatePolicy,
)
from netspecter.core.models import NetSpecterReport, RiskSeverity, WebFinding


class SecurityGateEvaluator:
    """Evaluates security reports against a declared GatePolicy."""

    def __init__(self, policy: GatePolicy | None = None) -> None:
        self.policy = policy or GatePolicy()

    def evaluate(
        self,
        report_data: NetSpecterReport | dict[str, Any] | str | Path,
        baseline_data: NetSpecterReport | dict[str, Any] | str | Path | None = None,
    ) -> GateEvaluationResult:
        """
        Evaluates scan findings against policy rules.
        Supports differential baseline analysis: only new vulnerabilities trigger failures.
        """
        current_report = self._normalize_report(report_data)
        baseline_report = self._normalize_report(baseline_data) if baseline_data else None

        result = GateEvaluationResult(
            policy_applied=self.policy,
            ci_context=detect_ci_context(),
        )

        all_findings = self._extract_findings(current_report)
        open_ports = self._extract_open_ports(current_report)
        tls_info = self._extract_tls_info(current_report)

        # Baseline comparison
        active_findings = all_findings
        if baseline_report:
            result.is_differential = True
            baseline_findings = self._extract_findings(baseline_report)
            baseline_signatures = {self._finding_signature(f) for f in baseline_findings}

            new_findings: list[dict[str, Any]] = []
            existing_findings: list[dict[str, Any]] = []

            for f in all_findings:
                sig = self._finding_signature(f)
                if sig in baseline_signatures:
                    existing_findings.append(f)
                else:
                    new_findings.append(f)

            current_signatures = {self._finding_signature(f) for f in all_findings}
            resolved_count = sum(
                1
                for bf in baseline_findings
                if self._finding_signature(bf) not in current_signatures
            )

            result.new_findings_count = len(new_findings)
            result.existing_findings_count = len(existing_findings)
            result.resolved_findings_count = resolved_count

            if self.policy.differential_mode:
                active_findings = new_findings

        # Calculate severity counts for active findings
        result.total_findings = len(active_findings)
        result.critical_count = sum(
            1 for f in active_findings if f.get("severity") == RiskSeverity.CRITICAL.value
        )
        result.high_count = sum(
            1 for f in active_findings if f.get("severity") == RiskSeverity.HIGH.value
        )
        result.medium_count = sum(
            1 for f in active_findings if f.get("severity") == RiskSeverity.MEDIUM.value
        )
        result.low_count = sum(
            1 for f in active_findings if f.get("severity") == RiskSeverity.LOW.value
        )
        result.info_count = sum(
            1 for f in active_findings if f.get("severity") == RiskSeverity.INFO.value
        )

        # 1. Evaluate Critical threshold
        if result.critical_count > self.policy.max_critical:
            result.add_violation(
                rule_name="max_critical_threshold",
                severity=RiskSeverity.CRITICAL,
                message=(
                    f"max_critical threshold exceeded: Critical findings ({result.critical_count}) exceeded "
                    f"maximum permitted limit ({self.policy.max_critical})."
                ),
            )

        # 2. Evaluate High threshold
        if result.high_count > self.policy.max_high:
            result.add_violation(
                rule_name="max_high_threshold",
                severity=RiskSeverity.HIGH,
                message=(
                    f"High findings ({result.high_count}) exceeded "
                    f"maximum permitted limit ({self.policy.max_high})."
                ),
            )

        # 3. Evaluate Medium threshold
        if result.medium_count > self.policy.max_medium:
            severity = RiskSeverity.HIGH if self.policy.strict_mode else RiskSeverity.MEDIUM
            result.add_violation(
                rule_name="max_medium_threshold",
                severity=severity,
                message=(
                    f"Medium findings ({result.medium_count}) exceeded "
                    f"maximum permitted limit ({self.policy.max_medium})."
                ),
            )

        # 4. Evaluate Low threshold (if configured)
        if self.policy.max_low is not None and result.low_count > self.policy.max_low:
            result.add_violation(
                rule_name="max_low_threshold",
                severity=RiskSeverity.LOW,
                message=(
                    f"Low findings ({result.low_count}) exceeded "
                    f"maximum permitted limit ({self.policy.max_low})."
                ),
            )

        # 5. Evaluate Prohibited CWEs & OWASP categories
        for finding in active_findings:
            if self._is_allowlisted(finding):
                continue

            cwe = finding.get("cwe_id")
            if cwe and cwe.upper() in [x.upper() for x in self.policy.fail_on_cwe]:
                result.add_violation(
                    rule_name="prohibited_cwe",
                    severity=RiskSeverity.CRITICAL,
                    message=f"Disallowed CWE identified: {cwe} - {finding.get('title')}",
                    finding_ref=finding.get("id"),
                    cwe_id=cwe,
                    endpoint=finding.get("endpoint"),
                    remediation=finding.get("remediation"),
                )

            owasp = finding.get("owasp_tag")
            if owasp:
                for prohibited_owasp in self.policy.fail_on_owasp:
                    if prohibited_owasp.lower() in owasp.lower():
                        result.add_violation(
                            rule_name="prohibited_owasp_category",
                            severity=RiskSeverity.HIGH,
                            message=f"Disallowed OWASP category: {owasp} on {finding.get('endpoint')}",
                            finding_ref=finding.get("id"),
                            endpoint=finding.get("endpoint"),
                            remediation=finding.get("remediation"),
                        )

            # 6. Evaluate Secret Detection
            if self.policy.fail_on_secrets:
                category = str(finding.get("category", "")).lower()
                title = str(finding.get("title", "")).lower()
                rule_name = str(finding.get("rule_name", "")).lower()
                if (
                    "secret" in category
                    or "credential" in category
                    or "token" in category
                    or "key" in category
                    or "private key" in title
                    or "api key" in title
                    or "secret" in title
                    or "access_key" in rule_name
                ):
                    result.add_violation(
                        rule_name="exposed_secret",
                        severity=RiskSeverity.CRITICAL,
                        message=f"Exposed secret or sensitive token detected: {finding.get('title')}",
                        finding_ref=finding.get("id"),
                        endpoint=finding.get("endpoint"),
                        remediation="Revoke exposed credentials immediately and purge from git history.",
                    )

        # 7. Evaluate TLS / Cryptography requirements
        actual_grade = tls_info.get("grade")
        if actual_grade and not self.policy.is_tls_grade_acceptable(actual_grade):
            result.add_violation(
                rule_name="minimum_tls_grade",
                severity=RiskSeverity.HIGH,
                message=(
                    f"TLS security grade '{actual_grade}' does not satisfy "
                    f"required minimum grade '{self.policy.min_tls_grade}'."
                ),
                endpoint=tls_info.get("endpoint"),
                remediation="Upgrade to TLS 1.3, disable weak cipher suites, and enforce Forward Secrecy.",
            )

        if self.policy.fail_on_expired_cert and tls_info.get("is_expired"):
            result.add_violation(
                rule_name="expired_tls_certificate",
                severity=RiskSeverity.CRITICAL,
                message="Target SSL/TLS certificate is expired or invalid.",
                endpoint=tls_info.get("endpoint"),
                remediation="Renew TLS certificate before deploying to production.",
            )

        if self.policy.block_on_broken_tls and tls_info.get("insecure_ciphers_count", 0) > 0:
            result.add_violation(
                rule_name="broken_tls",
                severity=RiskSeverity.HIGH,
                message=(
                    f"Disallowed broken/insecure cipher suites detected "
                    f"({tls_info.get('insecure_ciphers_count')})."
                ),
                endpoint=tls_info.get("endpoint"),
                remediation="Disable SSLv3, TLS 1.0, RC4, 3DES and enforce secure cipher suites with PFS.",
            )

        # 8. Evaluate Unauthorized Open Ports
        if self.policy.fail_on_unauthorized_ports:
            prohibited_ports = set(self.policy.fail_on_unauthorized_ports)
            for port in open_ports:
                if port in prohibited_ports:
                    result.add_violation(
                        rule_name="prohibited_port",
                        severity=RiskSeverity.HIGH,
                        message=f"Unauthorized listening network port {port} detected.",
                        endpoint=f"port:{port}",
                        remediation=f"Block inbound port {port} via firewall or security group.",
                    )

        result.finalize()
        return result

    def _normalize_report(self, data: Any) -> dict[str, Any]:
        """Converts diverse report input formats into a canonical dictionary."""
        if data is None:
            return {}
        if isinstance(data, NetSpecterReport):
            return data.model_dump()
        if hasattr(data, "model_dump"):
            return data.model_dump()
        if isinstance(data, (str, Path)):
            path = Path(data)
            if path.exists() and path.is_file():
                return json.loads(path.read_text(encoding="utf-8"))
            try:
                return json.loads(str(data))
            except Exception:
                return {}
        if isinstance(data, dict):
            return data
        return {}

    def _extract_findings(self, report: dict[str, Any]) -> list[dict[str, Any]]:
        """Extracts all web, template, API, secret, and crawl findings from report."""
        findings: list[dict[str, Any]] = []

        # Top-level all_findings
        for f in report.get("all_findings", []):
            findings.append(self._to_finding_dict(f))

        # Web audits findings
        for web in report.get("web_audits", []):
            web_findings = getattr(web, "findings", None)
            if web_findings is None and isinstance(web, dict):
                web_findings = web.get("findings", [])
            for f in web_findings or []:
                fd = self._to_finding_dict(f)
                if fd and fd not in findings:
                    findings.append(fd)

        # Secret report findings
        sec = report.get("secret_report") or report.get("secrets_report")
        if sec:
            sec_findings = getattr(sec, "findings", None)
            if sec_findings is None and isinstance(sec, dict):
                sec_findings = sec.get("findings", [])
            for f in sec_findings or []:
                fd = self._to_finding_dict(f)
                if fd and fd not in findings:
                    findings.append(fd)

        # TLS / Crypto findings
        tls_rep = report.get("tls_audit") or report.get("crypto_audit")
        if tls_rep:
            tls_findings = getattr(tls_rep, "findings", None)
            if tls_findings is None and isinstance(tls_rep, dict):
                tls_findings = tls_rep.get("findings", [])
            for f in tls_findings or []:
                fd = self._to_finding_dict(f)
                if fd and fd not in findings:
                    findings.append(fd)

        # Crawl audit findings
        crawl = report.get("crawl_audit")
        if crawl:
            crawl_findings = getattr(crawl, "findings", None)
            if crawl_findings is None and isinstance(crawl, dict):
                crawl_findings = crawl.get("findings", [])
            for f in crawl_findings or []:
                fd = self._to_finding_dict(f)
                if fd and fd not in findings:
                    findings.append(fd)

        # Cloud findings
        cloud = report.get("cloud_audit")
        if cloud:
            cloud_findings = getattr(cloud, "findings", None)
            if cloud_findings is None and isinstance(cloud, dict):
                cloud_findings = cloud.get("findings", [])
            for f in cloud_findings or []:
                fd = self._to_finding_dict(f)
                if fd and fd not in findings:
                    findings.append(fd)

        return findings

    def _to_finding_dict(self, finding: Any) -> dict[str, Any]:
        """Normalizes finding object or dict into a standard dictionary."""
        if isinstance(finding, WebFinding):
            return finding.model_dump()
        if hasattr(finding, "model_dump"):
            dumped = finding.model_dump()
            if "source_url" in dumped and "endpoint" not in dumped:
                dumped["endpoint"] = dumped["source_url"]
            if "rule_name" in dumped and "title" not in dumped:
                dumped["title"] = dumped["rule_name"]
            if "risk_severity" in dumped and "severity" not in dumped:
                dumped["severity"] = dumped["risk_severity"]
            return dumped
        if isinstance(finding, dict):
            # Normalize severity to string value
            sev = finding.get("severity") or finding.get("risk_severity")
            if isinstance(sev, RiskSeverity):
                sev = sev.value
            elif isinstance(sev, str):
                sev = sev.upper()
            title = finding.get("title") or finding.get("rule_name") or ""
            endpoint = finding.get("endpoint") or finding.get("source_url") or ""
            return {
                "id": str(finding.get("id", "")),
                "title": title,
                "severity": sev or RiskSeverity.INFO.value,
                "endpoint": endpoint,
                "description": finding.get("description", ""),
                "category": str(finding.get("category", "General")),
                "cwe_id": finding.get("cwe_id"),
                "owasp_tag": finding.get("owasp_tag") or finding.get("owasp_category"),
                "remediation": finding.get("remediation", ""),
                "rule_name": finding.get("rule_name") or title,
            }
        return {}

    def _extract_open_ports(self, report: dict[str, Any]) -> list[int]:
        """Extracts unique open port numbers discovered across scanned hosts."""
        ports: set[int] = set()
        for host in report.get("hosts", []):
            host_ports = getattr(host, "ports", None)
            if host_ports is None and isinstance(host, dict):
                host_ports = host.get("ports", [])
            for p in host_ports or []:
                status = (
                    getattr(p, "status", None) if not isinstance(p, dict) else p.get("status", "")
                )
                is_open = (
                    getattr(p, "is_open", False)
                    if not isinstance(p, dict)
                    else p.get("is_open", False)
                )
                if status == "open" or status == 1 or is_open:
                    port_num = (
                        getattr(p, "port", None) if not isinstance(p, dict) else p.get("port")
                    )
                    if isinstance(port_num, int):
                        ports.add(port_num)
        return sorted(ports)

    def _extract_tls_info(self, report: dict[str, Any]) -> dict[str, Any]:
        """Extracts TLS grade and certificate health from web audits or crypto audits."""
        # 1. Check standalone tls_audit or crypto_audit
        tls_rep = report.get("tls_audit") or report.get("crypto_audit")
        if tls_rep:
            ciphers = getattr(tls_rep, "ciphers", None)
            if ciphers is None and isinstance(tls_rep, dict):
                ciphers = tls_rep.get("ciphers", [])
            insecure_count = getattr(tls_rep, "insecure_ciphers_count", None)
            if insecure_count is None and isinstance(tls_rep, dict):
                insecure_count = tls_rep.get("insecure_ciphers_count", 0)
            if not insecure_count and ciphers:
                insecure_count = sum(
                    1
                    for c in ciphers
                    if str(
                        getattr(c, "strength", getattr(c, "risk_severity", ""))
                        if not isinstance(c, dict)
                        else c.get("strength", c.get("risk_severity", ""))
                    ).upper()
                    in ("BROKEN", "INSECURE")
                )
            target = (
                getattr(tls_rep, "target_host", getattr(tls_rep, "target", ""))
                if not isinstance(tls_rep, dict)
                else (tls_rep.get("target_host") or tls_rep.get("target", ""))
            )
            return {
                "grade": getattr(tls_rep, "grade", getattr(tls_rep, "overall_grade", "A"))
                if not isinstance(tls_rep, dict)
                else (tls_rep.get("grade") or tls_rep.get("overall_grade", "A")),
                "is_expired": getattr(tls_rep, "is_expired", False)
                if not isinstance(tls_rep, dict)
                else tls_rep.get("is_expired", False),
                "endpoint": target,
                "insecure_ciphers_count": insecure_count or 0,
            }

        # 2. Check web_audits -> tls_audit
        for web in report.get("web_audits", []):
            tls = (
                getattr(web, "tls_audit", None)
                if not isinstance(web, dict)
                else web.get("tls_audit")
            )
            if tls:
                grade = (
                    getattr(tls, "grade", "A")
                    if not isinstance(tls, dict)
                    else tls.get("grade", "A")
                )
                is_expired = (
                    getattr(tls, "is_expired", False)
                    if not isinstance(tls, dict)
                    else tls.get("is_expired", False)
                )
                endpoint = (
                    getattr(web, "target_url", "")
                    if not isinstance(web, dict)
                    else web.get("target_url", "")
                )
                return {
                    "grade": grade,
                    "is_expired": is_expired,
                    "endpoint": endpoint,
                    "insecure_ciphers_count": 0,
                }

        return {}

    def _finding_signature(self, finding: dict[str, Any]) -> str:
        """Constructs a deterministic fingerprint for deduplication and baseline diffing."""
        cwe = finding.get("cwe_id") or ""
        title = finding.get("title", "").strip().lower()
        endpoint = finding.get("endpoint", "").strip().lower()
        return f"{cwe}|{title}|{endpoint}"

    def _is_allowlisted(self, finding: dict[str, Any]) -> bool:
        """Checks if a finding is exempt via finding_id, CWE, or endpoint allowlists."""
        f_id = finding.get("id")
        if f_id and f_id in self.policy.allowlist_finding_ids:
            return True

        cwe = finding.get("cwe_id")
        if cwe and any(cwe.upper() == al.upper() for al in self.policy.allowlist_cwe):
            return True

        endpoint = finding.get("endpoint", "").lower()
        if endpoint and any(al.lower() in endpoint for al in self.policy.allowlist_endpoints):
            return True

        return False
