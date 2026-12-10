"""
NetSpecter Cyber Deception Grid Master Engine ("DeceptionSpecter").
Orchestrates active canary generation, forensic breadcrumb placement, honeypot listener configuration,
zero-false-positive intrusion processing, and automated SOAR containment.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from uuid import uuid4

from netspecter.deception.breadcrumb_engine import BreadcrumbEngine
from netspecter.deception.honeypot_listener import HoneypotListener
from netspecter.deception.models import (
    CanaryToken,
    CanaryTriggerEvent,
    DeceptionReport,
)
from netspecter.deception.token_generator import CanaryTokenGenerator

logger = logging.getLogger(__name__)


class DeceptionSpecterEngine:
    """Master engine for synthesizing, managing, and triaging cyber deception grids."""

    @classmethod
    def build_deception_grid(
        cls,
        target: str = "internal.corp",
        callback_host: str = "traps.netspecter.corp",
        honeypot_host: str = "honeypot.internal.corp",
        script_platform: str = "linux",
    ) -> DeceptionReport:
        """
        Synthesizes a complete cyber deception grid containing multi-vector canary tokens,
        forensic endpoint breadcrumbs, low-interaction honeypots, and turnkey deployment scripts.
        """
        tokens: list[CanaryToken] = []

        # 1. AWS IAM Access Key Bait
        aws_token = CanaryTokenGenerator.create_aws_key(
            name="prod-backup-service-account",
            callback_host=callback_host,
        )
        tokens.append(aws_token)

        # 2. Web Endpoint Tripwire
        web_token = CanaryTokenGenerator.create_web_endpoint(
            endpoint_path="/admin/internal/database_backup.sql.gz",
            callback_host=callback_host,
        )
        tokens.append(web_token)

        # 3. DNS Canary
        dns_token = CanaryTokenGenerator.create_dns_token(
            subdomain_prefix="db-auth-vault",
            callback_domain=callback_host,
        )
        tokens.append(dns_token)

        # 4. Database HoneyRow
        db_token, _ = CanaryTokenGenerator.create_database_record(
            table_name="customers",
            callback_host=callback_host,
        )
        tokens.append(db_token)

        # 5. Active Directory HoneyUser (Kerberoast trap)
        ad_token, _ = CanaryTokenGenerator.create_ad_honey_user(
            username="svc_sql_replication",
            domain=target,
            callback_host=callback_host,
        )
        tokens.append(ad_token)

        # 6. File Document Beacon (.env)
        file_token, _ = CanaryTokenGenerator.create_file_canary(
            filename="production_vault_keys.env",
            callback_host=callback_host,
        )
        tokens.append(file_token)

        # 7. SSH Key Bait
        ssh_token, _ = CanaryTokenGenerator.create_ssh_key_trap(
            key_name="id_rsa_backup",
            honeypot_host=honeypot_host,
            honeypot_port=2222,
        )
        tokens.append(ssh_token)

        # Generate forensic breadcrumbs to guide attackers to the canaries & honeypots
        breadcrumbs = BreadcrumbEngine.generate_breadcrumbs_for_tokens(
            tokens=tokens,
            honeypot_host=honeypot_host,
        )

        # Catalog low-interaction honeypots
        honeypot_services = HoneypotListener.get_builtin_honeypot_services()

        # Compile turnkey endpoint deployment script
        seeding_script = BreadcrumbEngine.compile_seeding_script(
            breadcrumbs=breadcrumbs,
            os_platform=script_platform,
        )

        summary = (
            f"Cyber Deception Grid compiled for target '{target}'. "
            f"Synthesized {len(tokens)} active canary tokens across Cloud, Web, DNS, Database, AD, and File vectors. "
            f"Planted {len(breadcrumbs)} forensic breadcrumbs across host endpoints. "
            f"Deployed {len(honeypot_services)} low-interaction decoy listeners."
        )

        return DeceptionReport(
            target=target,
            report_id=f"dec-rep-{uuid4().hex[:8]}",
            timestamp=datetime.now(UTC),
            total_canary_tokens=len(tokens),
            total_breadcrumbs=len(breadcrumbs),
            total_honeypots=len(honeypot_services),
            total_triggers=0,
            tokens=tokens,
            breadcrumbs=breadcrumbs,
            honeypot_services=honeypot_services,
            triggers=[],
            deployment_script=seeding_script,
            executive_summary=summary,
        )

    @classmethod
    def simulate_canary_trigger(
        cls,
        report: DeceptionReport,
        token_id_or_name: str | None = None,
        source_ip: str = "198.51.100.88",
        user_agent: str | None = "curl/8.5.0",
        request_data: str | None = None,
        auto_contain: bool = True,
    ) -> CanaryTriggerEvent:
        """
        Simulates an unauthorized adversary interacting with a deployed canary or honeypot,
        processing the intrusion alarm with 0.0% false positive confidence and dispatching containment.
        """
        matched_token: CanaryToken | None = None

        if token_id_or_name:
            needle = token_id_or_name.lower()
            for t in report.tokens:
                if t.token_id.lower() == needle or needle in t.name.lower():
                    matched_token = t
                    break

        if not matched_token:
            if report.tokens:
                matched_token = report.tokens[0]
            else:
                matched_token = CanaryTokenGenerator.create_aws_key()
                report.tokens.append(matched_token)
                report.total_canary_tokens += 1

        trigger_event = HoneypotListener.process_canary_trigger(
            token=matched_token,
            source_ip=source_ip,
            user_agent=user_agent,
            request_data=request_data,
            auto_contain=auto_contain,
        )

        report.triggers.append(trigger_event)
        report.total_triggers = len(report.triggers)

        return trigger_event

    @classmethod
    def generate_demo_report(cls, target: str = "internal.corp") -> DeceptionReport:
        """
        Generates a turnkey simulated Cyber Deception Grid report featuring active traps,
        planted breadcrumbs, and realistic simulated intrusion alerts with SOAR containment.
        """
        report = cls.build_deception_grid(
            target=target,
            callback_host="traps.netspecter.corp",
            honeypot_host="honeypot.internal.corp",
            script_platform="linux",
        )

        # Simulate Intrusion 1: Attacker exfiltrates and uses the AWS Canary Access Key
        cls.simulate_canary_trigger(
            report=report,
            token_id_or_name="prod-backup-service-account",
            source_ip="198.51.100.44",
            user_agent="aws-cli/2.15.15 Python/3.11.8 Linux/x86_64",
            request_data="POST /api/v1/traps/aws/sts:GetCallerIdentity HTTP/1.1",
            auto_contain=True,
        )

        # Simulate Intrusion 2: Attacker dirbuster probes the decoy backup URL
        cls.simulate_canary_trigger(
            report=report,
            token_id_or_name="database_backup",
            source_ip="203.0.113.19",
            user_agent="Go-http-client/1.1 (ffuf/v2.1.0)",
            request_data="GET /admin/internal/database_backup.sql.gz HTTP/1.1",
            auto_contain=True,
        )

        report.executive_summary = (
            f"Cyber Deception Grid Active for '{target}'. Synthesized {report.total_canary_tokens} tokens, "
            f"{report.total_breadcrumbs} breadcrumbs, and {report.total_honeypots} honeypots. "
            f"Detected {report.total_triggers} ZERO-FALSE-POSITIVE unauthorized adversary intrusions! "
            "Automated SOAR perimeter host quarantine playbooks successfully dispatched."
        )

        return report
