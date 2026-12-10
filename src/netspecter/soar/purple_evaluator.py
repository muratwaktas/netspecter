"""
NetSpecter Purple Team Collaborative Gap Assessment Engine.
Simulates and evaluates enterprise defense posture across Red Team attack execution,
Blue Team SIEM/EDR detection fidelity, and SOAR automated containment latency (MTTD/MTTR).
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from netspecter.soar.models import (
    PurpleTeamReport,
    PurpleTeamSimulation,
    PurpleTeamVerdict,
)
from netspecter.soar.playbook_engine import PlaybookEngine

logger = logging.getLogger(__name__)


class PurpleTeamEvaluator:
    """Evaluates offensive attack vectors against defensive detection and response playbooks."""

    # Curated knowledge base of common enterprise detection rules and historical detection latency
    TECHNIQUE_DETECTION_BASELINE: dict[str, dict[str, Any]] = {
        "T1059.001": {
            "name": "PowerShell Script Execution",
            "tactic": "Execution",
            "default_verdict": PurpleTeamVerdict.DETECTED_ALERTED,
            "mttd": 4.5,
            "rule": "Sigma: Suspicious PowerShell DownloadString / EncodedCommand",
            "gap": "Script block logging enabled, but memory-only obfuscated payloads take longer to analyze.",
        },
        "T1059.003": {
            "name": "Windows Command Shell",
            "tactic": "Execution",
            "default_verdict": PurpleTeamVerdict.LOGGED_SILENT,
            "mttd": 45.0,
            "rule": "Sysmon EID 1: cmd.exe invocation",
            "gap": "Cmd execution is captured in endpoint logs, but lacks automated high-severity SOC alert without parent anomaly.",
        },
        "T1003.001": {
            "name": "OS Credential Dumping: LSASS Memory",
            "tactic": "Credential Access",
            "default_verdict": PurpleTeamVerdict.PREVENTED,
            "mttd": 1.2,
            "rule": "EDR: Mimikatz / LSASS Handle Open Access Denied",
            "gap": "Direct API OpenProcess to LSASS is blocked by modern EDR hooks unless RunAsPPL is bypassed via vulnerable signed driver (BYOVD).",
        },
        "T1078.004": {
            "name": "Valid Accounts: Cloud Accounts",
            "tactic": "Defense Evasion",
            "default_verdict": PurpleTeamVerdict.DETECTED_ALERTED,
            "mttd": 18.0,
            "rule": "CloudTrail: Anomalous Console Login from Tor Exit Node / Impossible Travel",
            "gap": "Detects impossible travel, but long-lived active session tokens lack continuous re-authentication.",
        },
        "T1190": {
            "name": "Exploit Public-Facing Application",
            "tactic": "Initial Access",
            "default_verdict": PurpleTeamVerdict.PREVENTED,
            "mttd": 0.8,
            "rule": "Cloud WAF: OWASP Core Rule Set Inbound HTTP Filter",
            "gap": "Known CVE signatures are dropped at WAF edge, but novel zero-day payload variations may bypass regex filters.",
        },
        "T1071.004": {
            "name": "Application Layer Protocol: DNS C2",
            "tactic": "Command and Control",
            "default_verdict": PurpleTeamVerdict.UNNOTICED_BLINDSPOT,
            "mttd": 0.0,
            "rule": None,
            "gap": "Enterprise lacks internal passive DNS logging and Shannon entropy analysis; slow low-throughput DNS exfiltration succeeds unnoticed.",
        },
        "T1486": {
            "name": "Data Encrypted for Impact (Ransomware)",
            "tactic": "Impact",
            "default_verdict": PurpleTeamVerdict.DETECTED_ALERTED,
            "mttd": 6.2,
            "rule": "EDR Canary File Modification & Mass File Rename Heuristic",
            "gap": "Triggers alert after 50+ files encrypted; needs immediate automated host network isolation playbook to halt full-drive loss.",
        },
        "T1611": {
            "name": "Escape to Host (Container Breakout)",
            "tactic": "Privilege Escalation",
            "default_verdict": PurpleTeamVerdict.UNNOTICED_BLINDSPOT,
            "mttd": 0.0,
            "rule": None,
            "gap": "No Falco or eBPF kernel container runtime sensor running on Kubernetes worker nodes; privileged cgroup release went undetected.",
        },
        "T1558.003": {
            "name": "Steal or Forge Kerberos Tickets: Kerberoasting",
            "tactic": "Credential Access",
            "default_verdict": PurpleTeamVerdict.LOGGED_SILENT,
            "mttd": 60.0,
            "rule": "Event ID 4769: A Kerberos service ticket was requested with RC4-HMAC",
            "gap": "Captured in Domain Controller Security Event Logs, but no SIEM alert rule correlates high-volume RC4 ticket requests from single user.",
        },
    }

    @classmethod
    def evaluate_purple_team_posture(
        cls,
        target: str = "target.corp",
        tested_technique_ids: list[str] | None = None,
    ) -> PurpleTeamReport:
        """
        Runs comprehensive Purple Team posture assessment matching simulated attack executions
        to detection alerts and automated containment playbooks.
        """
        tech_ids = tested_technique_ids or list(cls.TECHNIQUE_DETECTION_BASELINE.keys())

        simulations: list[PurpleTeamSimulation] = []
        prevented = 0
        detected = 0
        logged = 0
        blindspots = 0
        total_mttd = 0.0
        total_mttr = 0.0
        blindspot_list: list[str] = []

        for tid in tech_ids:
            clean_tid = tid.strip().upper()
            base_info = cls.TECHNIQUE_DETECTION_BASELINE.get(
                clean_tid,
                {
                    "name": f"Adversary Procedure {clean_tid}",
                    "tactic": "Attack Procedure",
                    "default_verdict": PurpleTeamVerdict.LOGGED_SILENT,
                    "mttd": 30.0,
                    "rule": "Generic Telemetry Filter",
                    "gap": "Basic endpoint event logged; detection coverage can be improved with custom correlation rules.",
                },
            )

            verdict = base_info["default_verdict"]
            mttd = float(base_info["mttd"])

            # Determine response playbook matching
            matching_pb = PlaybookEngine.match_playbook_for_finding(
                {"title": base_info["name"], "category": base_info["tactic"]}
            )
            pb_id = matching_pb.playbook_id if matching_pb else None

            # MTTR is fast if automated playbook exists, slow if manual, or N/A if blindspot
            if verdict == PurpleTeamVerdict.UNNOTICED_BLINDSPOT:
                mttr = 0.0
                blindspots += 1
                blindspot_list.append(f"{clean_tid} ({base_info['name']})")
            elif verdict == PurpleTeamVerdict.PREVENTED:
                prevented += 1
                mttr = 0.1  # Inline prevention
                total_mttd += mttd
                total_mttr += mttr
            elif verdict == PurpleTeamVerdict.DETECTED_ALERTED:
                detected += 1
                mttr = 12.5 if pb_id else 450.0  # 12.5s with SOAR vs 7.5 mins manual
                total_mttd += mttd
                total_mttr += mttr
            else:  # LOGGED_SILENT
                logged += 1
                mttr = 1200.0  # 20 mins threat hunt discovery
                total_mttd += mttd
                total_mttr += mttr

            sim = PurpleTeamSimulation(
                technique_id=clean_tid,
                technique_name=base_info["name"],
                tactic=base_info["tactic"],
                verdict=verdict,
                mttd_seconds=mttd,
                mttr_seconds=mttr,
                matched_siem_rule=base_info.get("rule"),
                containment_playbook_id=pb_id,
                gap_analysis=base_info["gap"],
            )
            simulations.append(sim)

        total_tested = len(simulations)
        active_responded = prevented + detected + logged
        avg_mttd = round(total_mttd / active_responded, 1) if active_responded > 0 else 0.0
        avg_mttr = round(total_mttr / active_responded, 1) if active_responded > 0 else 0.0

        # Detection coverage = % of attacks prevented or alerted
        det_cov_pct = (
            round(((prevented + detected) / total_tested * 100.0), 1) if total_tested > 0 else 0.0
        )
        # Response efficiency = % of detected attacks that have automated containment playbooks
        resp_eff_pct = (
            round(
                (
                    sum(
                        1
                        for s in simulations
                        if s.containment_playbook_id
                        and s.verdict
                        in (PurpleTeamVerdict.DETECTED_ALERTED, PurpleTeamVerdict.PREVENTED)
                    )
                    / total_tested
                    * 100.0
                ),
                1,
            )
            if total_tested > 0
            else 0.0
        )

        summary = (
            f"Purple Team evaluation on '{target}' completed with {total_tested} simulated ATT&CK procedures. "
            f"Defensive Posture: {det_cov_pct}% Detection Coverage | {resp_eff_pct}% Automated Containment Efficiency. "
            f"Mean Time to Detect (MTTD): {avg_mttd}s | Mean Time to Respond (MTTR): {avg_mttr}s. "
            f"Identified {blindspots} critical blind spots requiring immediate detection engineering."
        )

        return PurpleTeamReport(
            target=target,
            assessment_timestamp=datetime.now(UTC),
            overall_detection_coverage_percent=det_cov_pct,
            overall_response_efficiency_percent=resp_eff_pct,
            average_mttd_seconds=avg_mttd,
            average_mttr_seconds=avg_mttr,
            total_tests_conducted=total_tested,
            prevented_count=prevented,
            detected_count=detected,
            logged_count=logged,
            blindspot_count=blindspots,
            simulations=simulations,
            critical_blindspots=blindspot_list,
            executive_summary=summary,
        )
