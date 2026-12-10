"""
NetSpecter Master SOAR & Purple Team Engine ("SpecterSOAR").
Unified orchestrator executing real-time SIEM event streaming, automated incident containment playbooks,
MITRE D3FEND countermeasure matrix evaluation, and collaborative Purple Team posture scoring.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from netspecter.core.models import RiskSeverity, WebFinding
from netspecter.soar.d3fend_matrix import D3fendMatrixEngine
from netspecter.soar.models import (
    D3fendMatrixResult,
    PlaybookExecutionResult,
    PurpleTeamReport,
    SiemFormat,
    SiemStreamLog,
    SoarReport,
)
from netspecter.soar.playbook_engine import PlaybookEngine
from netspecter.soar.purple_evaluator import PurpleTeamEvaluator
from netspecter.soar.siem_streamer import SiemStreamer

logger = logging.getLogger(__name__)


class SpecterSoarEngine:
    """Master Security Orchestration, Automation, Response (SOAR) & Purple Team Engine."""

    @classmethod
    async def run_assessment(
        cls,
        findings: Sequence[WebFinding | dict[str, Any]],
        target: str = "enterprise.corp",
        siem_format: SiemFormat = SiemFormat.ECS,
        siem_endpoint: str | None = None,
        auth_token: str | None = None,
        dry_run: bool = True,
        auto_contain: bool = False,
    ) -> SoarReport:
        """
        Executes a complete SOAR and Purple Team orchestration cycle for the given security findings.
        """
        logger.info(
            "Executing SpecterSOAR assessment for target '%s' (findings: %d)", target, len(findings)
        )

        # 1. Universal SIEM Streaming / Serialization
        siem_logs: list[SiemStreamLog] = []
        if findings:
            siem_logs = await SiemStreamer.batch_stream_findings(
                findings=findings,
                format_type=siem_format,
                endpoint=siem_endpoint,
                auth_token=auth_token,
                dry_run=dry_run,
            )

        # 2. Extract ATT&CK techniques from findings
        extracted_attack_ids: set[str] = set()
        for f in findings:
            if isinstance(f, WebFinding):
                if getattr(f, "cwe_id", None):
                    extracted_attack_ids.add("T1190")
                if "ransomware" in f.title.lower():
                    extracted_attack_ids.add("T1486")
                if "bola" in f.title.lower() or "bfla" in f.title.lower():
                    extracted_attack_ids.add("T1190")
                if (
                    "iam" in f.title.lower()
                    or "aws" in f.title.lower()
                    or "azure" in f.title.lower()
                ):
                    extracted_attack_ids.add("T1078.004")
                if "ad" in f.title.lower() or "kerberos" in f.title.lower():
                    extracted_attack_ids.add("T1003.001")
            elif isinstance(f, dict):
                t_str = str(f.get("title", "")).lower()
                if "ransomware" in t_str:
                    extracted_attack_ids.add("T1486")
                if "cloud" in t_str or "iam" in t_str:
                    extracted_attack_ids.add("T1078.004")
                if "bola" in t_str:
                    extracted_attack_ids.add("T1190")

        # Fallback to standard baseline if few findings
        if len(extracted_attack_ids) < 3:
            extracted_attack_ids.update(
                ["T1059.001", "T1003.001", "T1190", "T1078.004", "T1486", "T1071.004"]
            )

        # 3. MITRE D3FEND Countermeasure Matrix Evaluation
        d3fend_result: D3fendMatrixResult = D3fendMatrixEngine.evaluate_matrix(
            attack_techniques=list(extracted_attack_ids)
        )

        # 4. Purple Team Collaborative Gap Assessment
        purple_report: PurpleTeamReport = PurpleTeamEvaluator.evaluate_purple_team_posture(
            target=target,
            tested_technique_ids=list(extracted_attack_ids),
        )

        # 5. Playbook Matching & Automated/Simulated Containment
        available_pbs = PlaybookEngine.list_playbooks()
        executed_pbs: list[PlaybookExecutionResult] = []

        # Find critical/high findings eligible for automated containment
        for item in findings:
            sev_str = ""
            if isinstance(item, WebFinding):
                sev_str = (
                    item.severity.value if hasattr(item.severity, "value") else str(item.severity)
                )
            elif isinstance(item, dict):
                sev_str = str(item.get("severity", "MEDIUM"))

            if sev_str.upper() in ("CRITICAL", "HIGH"):
                matched_pb = PlaybookEngine.match_playbook_for_finding(item)
                if matched_pb:
                    # Prevent duplicate executions of same playbook in one run
                    if not any(ep.playbook_id == matched_pb.playbook_id for ep in executed_pbs):
                        exec_res = PlaybookEngine.execute_playbook(
                            playbook_or_id=matched_pb,
                            dry_run=not auto_contain,
                        )
                        executed_pbs.append(exec_res)

        return SoarReport(
            target=target,
            report_id=f"soar-{uuid4().hex[:8]}",
            created_at=datetime.now(UTC),
            siem_events_generated=len(siem_logs),
            siem_stream_logs=siem_logs,
            available_playbooks=available_pbs,
            executed_playbooks=executed_pbs,
            d3fend_matrix=d3fend_result,
            purple_team_report=purple_report,
        )

    @classmethod
    async def generate_demo_report_async(cls, target: str = "enterprise.corp") -> SoarReport:
        """Create a rich, pre-populated demonstration report showcasing all SOAR capabilities."""
        sample_findings = [
            WebFinding(
                id="FINDING-CRIT-RANSOM-01",
                title="[THREAT INTEL] Active LockBit 3.0 Ransomware Staging",
                severity=RiskSeverity.CRITICAL,
                category="Ransomware & Extortion",
                url=f"https://{target}/api/upload",
                endpoint="/api/upload",
                description="High-velocity file encryption preparation and canary file modification detected.",
                remediation="Execute Emergency Host Network Isolation playbook immediately.",
                cve_id="CVE-2024-6387",
            ),
            WebFinding(
                id="FINDING-CRIT-IAM-02",
                title="[CLOUD CIEM] AWS IAM AdministratorAccess Privilege Escalation",
                severity=RiskSeverity.CRITICAL,
                category="Cloud IAM Escalation",
                url=f"https://{target}/cloud/aws/iam",
                endpoint="iam:CreatePolicyVersion",
                description="Compromised developer access key actively assuming wildcard admin boundary.",
                remediation="Execute AWS IAM Credential Isolation and revoke active STS sessions.",
            ),
            WebFinding(
                id="FINDING-HIGH-BOLA-03",
                title="[API SECURITY] Broken Object Level Authorization (BOLA) on Tenant Invoices",
                severity=RiskSeverity.HIGH,
                category="API Security - BOLA",
                url=f"https://{target}/api/v1/invoices/9921",
                endpoint="/api/v1/invoices/{id}",
                description="Cross-tenant horizontal object access allows unauthenticated billing exfiltration.",
                remediation="Add attacker IP to Edge WAF blockset and enforce object ownership claims.",
            ),
            WebFinding(
                id="FINDING-HIGH-DNS-04",
                title="[BRAND DEFENSE] Active Lookalike Phishing Domain: secure-login-enterprise.com",
                severity=RiskSeverity.HIGH,
                category="Brand Defense & OSINT",
                url="https://secure-login-enterprise.com",
                endpoint="secure-login-enterprise.com",
                description="Homoglyph domain registered with active MX record weaponized for credential harvesting.",
                remediation="Deploy DNS Sinkhole Redirection and notify registrar.",
            ),
        ]

        return await cls.run_assessment(
            findings=sample_findings,
            target=target,
            siem_format=SiemFormat.ECS,
            dry_run=True,
            auto_contain=False,
        )

    @classmethod
    def generate_demo_report(cls, target: str = "enterprise.corp") -> SoarReport:
        """Synchronous wrapper for generate_demo_report_async."""
        import asyncio
        import concurrent.futures

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop and loop.is_running():
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                return executor.submit(
                    lambda: asyncio.run(cls.generate_demo_report_async(target))
                ).result()
        return asyncio.run(cls.generate_demo_report_async(target))
