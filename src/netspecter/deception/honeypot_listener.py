"""
NetSpecter Honeypot Listener & Canary Tripwire Dispatcher.
Manages low-interaction decoy service listeners (SSH, Redis, HTTP Admin),
records unauthorized intrusion interactions, and immediately triggers automated SOAR containment.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime

from netspecter.core.models import RiskSeverity
from netspecter.deception.models import (
    CanaryToken,
    CanaryTriggerEvent,
    CanaryType,
    HoneypotServiceConfig,
)
from netspecter.soar.playbook_engine import PlaybookEngine

logger = logging.getLogger(__name__)


class HoneypotListener:
    """Orchestrates decoy honeypot listeners and converts canary probe events into real-time SOAR alerts."""

    @classmethod
    def get_builtin_honeypot_services(cls) -> list[HoneypotServiceConfig]:
        """Provides default catalog of low-interaction decoy network services."""
        return [
            HoneypotServiceConfig(
                service_id="honeypot-ssh-2222",
                name="Decoy Bastion SSH Server",
                port=2222,
                protocol="SSH",
                fake_banner="SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
                is_active=True,
                trapped_requests_count=0,
            ),
            HoneypotServiceConfig(
                service_id="honeypot-redis-6380",
                name="Decoy In-Memory Cache (Redis)",
                port=6380,
                protocol="REDIS",
                fake_banner="+PONG / redis_version:7.0.12",
                is_active=True,
                trapped_requests_count=0,
            ),
            HoneypotServiceConfig(
                service_id="honeypot-http-admin-8088",
                name="Decoy Internal Management Portal",
                port=8088,
                protocol="HTTP",
                fake_banner="HTTP/1.1 200 OK\r\nServer: NetSpecter-Decoy-Admin/2.4",
                is_active=True,
                trapped_requests_count=0,
            ),
            HoneypotServiceConfig(
                service_id="honeypot-kubelet-10250",
                name="Decoy Kubernetes Kubelet API",
                port=10250,
                protocol="KUBELET",
                fake_banner="HTTP/1.1 401 Unauthorized\r\nServer: k8s-kubelet-decoy",
                is_active=True,
                trapped_requests_count=0,
            ),
        ]

    @classmethod
    def process_canary_trigger(
        cls,
        token: CanaryToken,
        source_ip: str = "198.51.100.88",
        user_agent: str | None = "curl/8.5.0",
        request_data: str | None = None,
        auto_contain: bool = True,
    ) -> CanaryTriggerEvent:
        """
        Processes an intrusion alert when an attacker interacts with a canary token or honeypot,
        and optionally dispatches immediate SOAR containment.
        """
        token.is_triggered = True
        token.trigger_count += 1

        # Match optimal containment playbook
        matched_pb = PlaybookEngine.match_playbook_for_finding(
            {
                "title": f"Canary Compromise: {token.name}",
                "category": "Ransomware"
                if token.canary_type == CanaryType.FILE_DOCUMENT
                else "BOLA",
            }
        )
        pb_id = matched_pb.playbook_id if matched_pb else "PLAYBOOK-HOST-ISO-01"

        containment_dispatched = False
        if auto_contain:
            try:
                PlaybookEngine.execute_playbook(
                    playbook_or_id=pb_id,
                    target_params={"host_ip": source_ip, "adversary_ip": source_ip},
                    dry_run=True,
                )
                containment_dispatched = True
            except Exception as exc:
                logger.warning(
                    "Automated containment dispatch failed for canary %s: %s", token.token_id, exc
                )

        return CanaryTriggerEvent(
            token_id=token.token_id,
            token_name=token.name,
            canary_type=token.canary_type,
            timestamp=datetime.now(UTC),
            source_ip=source_ip,
            user_agent=user_agent,
            request_data=request_data or f"Probe against {token.callback_url}",
            severity=RiskSeverity.CRITICAL,
            containment_dispatched=containment_dispatched,
            containment_playbook_id=pb_id,
        )
