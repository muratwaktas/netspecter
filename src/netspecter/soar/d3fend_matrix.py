"""
NetSpecter MITRE D3FEND Countermeasure & Defensive Mapping Matrix.
Maps discovered ATT&CK offensive techniques directly to standardized MITRE D3FEND defensive controls
across Model, Harden, Detect, Isolate, Deceive, and Evict tactics.
"""

from __future__ import annotations

import logging
from typing import Any

from netspecter.soar.models import (
    D3fendCountermeasure,
    D3fendMatrixResult,
    D3fendTactic,
)

logger = logging.getLogger(__name__)


class D3fendCatalog:
    """Knowledge catalog of MITRE D3FEND defensive countermeasures."""

    @classmethod
    def get_all_countermeasures(cls) -> list[D3fendCountermeasure]:
        return [
            # 1. Process Spawn Analysis (Detect)
            D3fendCountermeasure(
                d3fend_id="D3-PSA",
                name="Process Spawn Analysis",
                tactic=D3fendTactic.DETECT,
                description="Analyzes parent-child process lineage anomalies (e.g. web server or office binary spawning cmd/powershell/bash).",
                mitre_attack_techniques=["T1059", "T1059.001", "T1059.003", "T1059.004", "T1204"],
                technical_implementation="Deploy Sysmon Event ID 1 or Linux auditd execve rules flagging interactive shells spawned by daemons.",
                verification_rule="EventCode=1 ParentImage IN ('*nginx*', '*httpd*', '*w3wp*') Image IN ('*sh', '*powershell.exe')",
            ),
            # 2. Script Execution Analysis (Detect)
            D3fendCountermeasure(
                d3fend_id="D3-SEA",
                name="Script Execution Analysis",
                tactic=D3fendTactic.DETECT,
                description="Inspects dynamic scripting language execution contexts (PowerShell, VBScript, Python, WScript) via AMSI and AST parsers.",
                mitre_attack_techniques=["T1059.001", "T1059.005", "T1059.007", "T1064"],
                technical_implementation="Enable Microsoft PowerShell Script Block Logging (Event ID 4104) and enforce Constrained Language Mode.",
                verification_rule="EventCode=4104 ScriptBlockText IN ('*FromBase64String*', '*DownloadString*', '*IEX*')",
            ),
            # 3. LSA Subsystem Protection (Harden)
            D3fendCountermeasure(
                d3fend_id="D3-LSASSP",
                name="LSA Subsystem Protection",
                tactic=D3fendTactic.HARDEN,
                description="Prevents non-protected processes from reading or injecting code into LSASS process memory.",
                mitre_attack_techniques=["T1003", "T1003.001"],
                technical_implementation="Enable RunAsPPL (Protected Process Light) via registry HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\RunAsPPL=1.",
                verification_rule="reg query HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v RunAsPPL",
            ),
            # 4. Inbound Traffic Filtering (Harden)
            D3fendCountermeasure(
                d3fend_id="D3-ITF",
                name="Inbound Traffic Filtering",
                tactic=D3fendTactic.HARDEN,
                description="Filters unsolicited and malicious network packets, exploits, and SQLi/XSS/BOLA requests at perimeter ingress.",
                mitre_attack_techniques=["T1190", "T1110", "T1071.001"],
                technical_implementation="Enforce Web Application Firewall (WAF) OWASP Core Rule Set and dynamic geo-IP / threat intelligence IP blocks.",
                verification_rule="waf_action == 'BLOCK' and signature_matched in ('SQLi', 'RCE', 'BOLA')",
            ),
            # 5. Network Isolation (Isolate)
            D3fendCountermeasure(
                d3fend_id="D3-NI",
                name="Network Isolation",
                tactic=D3fendTactic.ISOLATE,
                description="Restricts network adapter interfaces to permit only authorized SOC management telemetry or completely drops traffic.",
                mitre_attack_techniques=["T1059", "T1486", "T1021", "T1210", "T1611"],
                technical_implementation="Trigger automated host firewall (iptables/netsh) quarantine rules or Kubernetes NetworkPolicy isolation.",
                verification_rule="iptables -L -n -v | grep 'DROP'",
            ),
            # 6. User Account Revocation (Evict)
            D3fendCountermeasure(
                d3fend_id="D3-UAR",
                name="User Account Revocation",
                tactic=D3fendTactic.EVICT,
                description="Invalidates authentication tokens, session cookies, and account enablement state across directory and cloud IdPs.",
                mitre_attack_techniques=["T1078", "T1078.001", "T1078.002", "T1078.004", "T1098"],
                technical_implementation="Call Microsoft Graph revokeSignInSessions or AWS IAM put-user-policy explicit deny and deactivate access keys.",
                verification_rule="az ad user show --id {user} --query accountEnabled",
            ),
            # 7. DNS Traffic Analysis (Detect)
            D3fendCountermeasure(
                d3fend_id="D3-DNSA",
                name="DNS Traffic Analysis",
                tactic=D3fendTactic.DETECT,
                description="Analyzes DNS queries for DGA (Domain Generation Algorithms), fast-flux domains, and high-entropy C2 tunneling.",
                mitre_attack_techniques=["T1071.004", "T1568.002", "T1048.003"],
                technical_implementation="Deploy Zeek DNS parser with Shannon entropy calculator alerting on subdomains > 4.5 entropy.",
                verification_rule="zeek_dns_query_length > 50 or shannon_entropy > 4.5",
            ),
            # 8. Decoy Environment (Deceive)
            D3fendCountermeasure(
                d3fend_id="D3-DE",
                name="Decoy Environment",
                tactic=D3fendTactic.DECEIVE,
                description="Deploys synthetic deceptive resources (canary files, honey tokens, false credentials) to immediately detect attacker reconnaissance.",
                mitre_attack_techniques=["T1082", "T1087", "T1046", "T1566"],
                technical_implementation="Seed honeypot AWS IAM access keys in public repos and deploy canary AWS tokens alerting via CloudTrail.",
                verification_rule="eventName IN ('GetCallerIdentity', 'DescribeInstances') AND userIdentity.userName == 'canary_dev'",
            ),
            # 9. File Access Analysis (Detect)
            D3fendCountermeasure(
                d3fend_id="D3-FAA",
                name="File Access Analysis",
                tactic=D3fendTactic.DETECT,
                description="Monitors file system modifications, anomalous mass renames, and encryption behaviors typical of ransomware.",
                mitre_attack_techniques=["T1005", "T1083", "T1486"],
                technical_implementation="Configure Auditd file watches on sensitive directories (/etc, /var/data) alerting on high-rate rename/write bursts.",
                verification_rule="rate(auditd_file_write_events) > 100/sec",
            ),
            # 10. Credential Transmission Scoping (Isolate)
            D3fendCountermeasure(
                d3fend_id="D3-CTS",
                name="Credential Transmission Scoping",
                tactic=D3fendTactic.ISOLATE,
                description="Restricts the blast radius and network path across which access tokens or Kerberos tickets can be replayed.",
                mitre_attack_techniques=["T1550", "T1550.001", "T1558"],
                technical_implementation="Enforce mTLS client certificate binding on OAuth tokens and configure Kerberos AES-only with FAST armoring.",
                verification_rule="token_bound_to_tls_cert == true",
            ),
            # 11. Job Execution Analysis (Detect)
            D3fendCountermeasure(
                d3fend_id="D3-JEA",
                name="Job Execution Analysis",
                tactic=D3fendTactic.DETECT,
                description="Audits automated task scheduling (cron, systemd timers, Windows Task Scheduler) for persistence implants.",
                mitre_attack_techniques=["T1053", "T1053.003", "T1053.005"],
                technical_implementation="Log Windows Event ID 4698 (A scheduled task was created) and hash cronfile updates.",
                verification_rule="EventCode=4698 TaskContent IN ('*powershell*', '*curl*', '*wget*')",
            ),
        ]


class D3fendMatrixEngine:
    """Evaluates coverage of MITRE D3FEND countermeasures against discovered or simulated attack vectors."""

    @classmethod
    def evaluate_matrix(
        cls,
        attack_techniques: list[str],
        active_countermeasures: list[str] | None = None,
    ) -> D3fendMatrixResult:
        """
        Calculates D3FEND coverage, tactic distributions, and prioritized defensive gaps.
        """
        all_cm = D3fendCatalog.get_all_countermeasures()
        active_cm_set = set(active_countermeasures or [cm.d3fend_id for cm in all_cm])

        # Normalize technique IDs (e.g. T1059.001 -> root T1059 also checks)
        normalized_attacks: list[str] = []
        for t in attack_techniques:
            clean = t.strip().upper()
            if clean and clean not in normalized_attacks:
                normalized_attacks.append(clean)

        covered: list[str] = []
        uncovered: list[str] = []
        tactic_counts: dict[str, int] = {t.value: 0 for t in D3fendTactic}
        gaps: list[dict[str, Any]] = []

        for attack_id in normalized_attacks:
            base_id = attack_id.split(".")[0]
            matching_cms = [
                cm
                for cm in all_cm
                if (
                    attack_id in cm.mitre_attack_techniques or base_id in cm.mitre_attack_techniques
                )
                and cm.d3fend_id in active_cm_set
            ]

            if matching_cms:
                covered.append(attack_id)
                for cm in matching_cms:
                    tactic_counts[cm.tactic.value] = tactic_counts.get(cm.tactic.value, 0) + 1
            else:
                uncovered.append(attack_id)
                # Find if any catalog countermeasure exists, even if inactive
                potential = [
                    cm
                    for cm in all_cm
                    if attack_id in cm.mitre_attack_techniques
                    or base_id in cm.mitre_attack_techniques
                ]
                rec_cm = potential[0].d3fend_id if potential else "D3-NI"
                impl = (
                    potential[0].technical_implementation
                    if potential
                    else "Enforce default isolation"
                )
                gaps.append(
                    {
                        "technique_id": attack_id,
                        "technique_name": f"ATT&CK Technique {attack_id}",
                        "recommended_countermeasure": rec_cm,
                        "implementation": impl,
                    }
                )

        total = len(normalized_attacks)
        coverage_score = round((len(covered) / total * 100.0), 1) if total > 0 else 100.0

        return D3fendMatrixResult(
            total_attack_techniques_analyzed=total,
            total_countermeasures_available=len(all_cm),
            covered_techniques=covered,
            uncovered_techniques=uncovered,
            coverage_score=coverage_score,
            tactic_coverage_distribution=tactic_counts,
            countermeasures=all_cm,
            high_priority_gaps=gaps,
        )
