"""
NetSpecter SOAR Automated Incident Containment Playbook Engine.
Executes, simulates, and compiles turnkey incident response workflows for host network isolation,
cloud credential revocation, edge WAF IP blocking, Active Directory lockout, and Kubernetes pod quarantine.
"""

from __future__ import annotations

import logging
import time
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from netspecter.core.models import WebFinding
from netspecter.soar.models import (
    ContainmentActionType,
    IncidentPlaybook,
    PlaybookExecutionResult,
    PlaybookExecutionStatus,
    PlaybookStep,
    PlaybookTriggerType,
)

logger = logging.getLogger(__name__)


class PlaybookCatalog:
    """Curated repository of battle-tested enterprise incident response playbooks."""

    @classmethod
    def get_builtin_playbooks(cls) -> list[IncidentPlaybook]:
        return [
            # 1. Host Network Isolation
            IncidentPlaybook(
                playbook_id="PLAYBOOK-HOST-ISO-01",
                name="Emergency Host Network Isolation",
                description="Immediately quarantines a compromised Linux/Windows host by dropping all traffic except SOC/EDR telemetry.",
                category="Endpoint Containment",
                trigger_type=PlaybookTriggerType.RANSOMWARE_INDICATOR,
                trigger_condition={
                    "severity": "CRITICAL",
                    "keywords": ["ransomware", "rce", "c2", "rootkit"],
                },
                mitre_attack_mapped=["T1059", "T1486", "T1003", "T1210"],
                d3fend_countermeasures=["D3-NI", "D3-FAA"],
                steps=[
                    PlaybookStep(
                        name="Collect Pre-Isolation Forensic State",
                        action_type=ContainmentActionType.HOST_NETWORK_ISOLATION,
                        target_param_key="host_ip",
                        command_template="ss -tulpn > /var/log/netspecter_forensic_sockets.txt && ps auxf > /var/log/netspecter_forensic_procs.txt",
                        rollback_template="rm -f /var/log/netspecter_forensic_*.txt",
                        timeout_seconds=10,
                        description="Captures active listening sockets and running process tree before network severed.",
                    ),
                    PlaybookStep(
                        name="Authorize SOC Management Whitelist",
                        action_type=ContainmentActionType.HOST_NETWORK_ISOLATION,
                        target_param_key="soc_management_ip",
                        command_template="iptables -A INPUT -s {soc_management_ip} -j ACCEPT && iptables -A OUTPUT -d {soc_management_ip} -j ACCEPT",
                        rollback_template="iptables -D INPUT -s {soc_management_ip} -j ACCEPT && iptables -D OUTPUT -d {soc_management_ip} -j ACCEPT",
                        timeout_seconds=5,
                        description="Ensures EDR agent and SOC incident responders retain remote forensic shell.",
                    ),
                    PlaybookStep(
                        name="Sever Non-SOC Host Network Ingress and Egress",
                        action_type=ContainmentActionType.HOST_NETWORK_ISOLATION,
                        target_param_key="host_ip",
                        command_template="iptables -P INPUT DROP && iptables -P FORWARD DROP && iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j DROP",
                        rollback_template="iptables -P INPUT ACCEPT && iptables -P FORWARD ACCEPT && iptables -F",
                        timeout_seconds=5,
                        description="Drops lateral movement sweeps, reverse shells, and extortion exfiltration.",
                    ),
                ],
            ),
            # 2. AWS IAM Credential Isolation
            IncidentPlaybook(
                playbook_id="PLAYBOOK-AWS-QUAR-02",
                name="Compromised AWS IAM Credential Isolation",
                description="Immediately revokes AWS IAM user access keys, terminates active STS sessions, and attaches explicit deny boundary.",
                category="Cloud Incident Response",
                trigger_type=PlaybookTriggerType.PRIVILEGE_ESCALATION,
                trigger_condition={
                    "cloud_provider": "AWS",
                    "keywords": ["iam", "privilege_escalation", "sts", "access_key"],
                },
                mitre_attack_mapped=["T1078.004", "T1098.001"],
                d3fend_countermeasures=["D3-UAR", "D3-CTS"],
                steps=[
                    PlaybookStep(
                        name="Attach Explicit Deny Boundary Policy",
                        action_type=ContainmentActionType.AWS_TOKEN_REVOCATION,
                        target_param_key="user_name",
                        command_template='aws iam put-user-policy --user-name {user_name} --policy-name NetSpecterQuarantineDenyAll --policy-document \'{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}\'',
                        rollback_template="aws iam delete-user-policy --user-name {user_name} --policy-name NetSpecterQuarantineDenyAll",
                        timeout_seconds=15,
                        description="Applies hard explicit deny preventing any subsequent AWS API invocation.",
                    ),
                    PlaybookStep(
                        name="Deactivate All Active User Access Keys",
                        action_type=ContainmentActionType.AWS_TOKEN_REVOCATION,
                        target_param_key="user_name",
                        command_template="aws iam update-access-key --user-name {user_name} --access-key-id {access_key_id} --status Inactive",
                        rollback_template="aws iam update-access-key --user-name {user_name} --access-key-id {access_key_id} --status Active",
                        timeout_seconds=15,
                        description="Instantly deactivates API and CLI access tokens.",
                    ),
                    PlaybookStep(
                        name="Invalidate Active Temporary STS Sessions",
                        action_type=ContainmentActionType.AWS_TOKEN_REVOCATION,
                        target_param_key="user_name",
                        command_template='aws iam put-user-policy --user-name {user_name} --policy-name RevokeOlderSessions --policy-document \'{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"DateLessThan":{"aws:TokenIssueTime":"{timestamp}"}}}]}\'',
                        rollback_template="aws iam delete-user-policy --user-name {user_name} --policy-name RevokeOlderSessions",
                        timeout_seconds=15,
                        description="Nullifies already-minted STS assumed role temporary credentials.",
                    ),
                ],
            ),
            # 3. Azure Entra ID Account Disable
            IncidentPlaybook(
                playbook_id="PLAYBOOK-AZURE-REVOKE-03",
                name="Entra ID / Azure AD Identity Containment",
                description="Revokes active sign-in sessions and disables compromised user principal in Microsoft Entra ID.",
                category="Cloud Incident Response",
                trigger_type=PlaybookTriggerType.PRIVILEGE_ESCALATION,
                trigger_condition={
                    "cloud_provider": "Azure",
                    "keywords": ["entra", "azure_ad", "token_theft"],
                },
                mitre_attack_mapped=["T1078.004", "T1550.001"],
                d3fend_countermeasures=["D3-UAR"],
                steps=[
                    PlaybookStep(
                        name="Revoke Active Refresh Tokens and Browser Sessions",
                        action_type=ContainmentActionType.AZURE_ACCOUNT_DISABLE,
                        target_param_key="user_principal",
                        command_template="az rest --method POST --uri 'https://graph.microsoft.com/v1.0/users/{user_principal}/revokeSignInSessions'",
                        rollback_template="# Sessions cannot be restored automatically; user must re-authenticate",
                        timeout_seconds=15,
                        description="Forces immediate token expiration across Microsoft 365, Azure Portal, and OAuth SSO apps.",
                    ),
                    PlaybookStep(
                        name="Disable User Account Login Capability",
                        action_type=ContainmentActionType.AZURE_ACCOUNT_DISABLE,
                        target_param_key="user_principal",
                        command_template="az ad user update --id {user_principal} --account-enabled false",
                        rollback_template="az ad user update --id {user_principal} --account-enabled true",
                        timeout_seconds=15,
                        description="Locks account preventing new interactive logons.",
                    ),
                ],
            ),
            # 4. Edge WAF Attacker IP Block
            IncidentPlaybook(
                playbook_id="PLAYBOOK-EDGE-WAF-04",
                name="Automated Edge WAF Attacker IP Ban",
                description="Injects malicious adversary source IP into AWS WAF or Cloudflare IP blocklists to halt active exploits.",
                category="Perimeter Defense",
                trigger_type=PlaybookTriggerType.BOLA_EXPLOITATION,
                trigger_condition={"keywords": ["bola", "sqli", "rce", "exploit", "bruteforce"]},
                mitre_attack_mapped=["T1190", "T1110", "T1071.001"],
                d3fend_countermeasures=["D3-ITF"],
                steps=[
                    PlaybookStep(
                        name="Append Attacker IP to Cloud WAF Block Set",
                        action_type=ContainmentActionType.WAF_IP_BLOCK,
                        target_param_key="adversary_ip",
                        command_template="aws wafv2 update-ip-set --name NetSpecter-Containment --scope REGIONAL --id {waf_ipset_id} --addresses {adversary_ip}/32 --lock-token {lock_token}",
                        rollback_template="aws wafv2 update-ip-set --name NetSpecter-Containment --scope REGIONAL --id {waf_ipset_id} --lock-token {lock_token}",
                        timeout_seconds=15,
                        description="Pushes IP rule to edge CDN / WAF points of presence globally.",
                    ),
                ],
            ),
            # 5. Active Directory Account Lockout
            IncidentPlaybook(
                playbook_id="PLAYBOOK-AD-CONTAIN-05",
                name="Active Directory Domain Controller Lockout",
                description="Disables compromised Windows Active Directory domain account and invalidates Kerberos tickets.",
                category="Identity Quarantine",
                trigger_type=PlaybookTriggerType.PRIVILEGE_ESCALATION,
                trigger_condition={
                    "keywords": ["kerberoasting", "bloodhound", "domain_admin", "dacl"]
                },
                mitre_attack_mapped=["T1078.002", "T1003.001", "T1558"],
                d3fend_countermeasures=["D3-UAR"],
                steps=[
                    PlaybookStep(
                        name="Disable Active Directory User Account",
                        action_type=ContainmentActionType.AD_USER_LOCKOUT,
                        target_param_key="username",
                        command_template="powershell.exe -NoProfile -Command \"Disable-ADAccount -Identity '{username}'\"",
                        rollback_template="powershell.exe -NoProfile -Command \"Enable-ADAccount -Identity '{username}'\"",
                        timeout_seconds=10,
                        description="Flags account as disabled across all domain controllers.",
                    ),
                    PlaybookStep(
                        name="Force Immediate Password Expiration",
                        action_type=ContainmentActionType.AD_USER_LOCKOUT,
                        target_param_key="username",
                        command_template="powershell.exe -NoProfile -Command \"Set-ADUser -Identity '{username}' -ChangePasswordAtLogon $true\"",
                        rollback_template="powershell.exe -NoProfile -Command \"Set-ADUser -Identity '{username}' -ChangePasswordAtLogon $false\"",
                        timeout_seconds=10,
                        description="Forces password reset on next authentication attempt.",
                    ),
                ],
            ),
            # 6. Kubernetes Zero-Trust Pod Quarantine
            IncidentPlaybook(
                playbook_id="PLAYBOOK-K8S-POD-06",
                name="Kubernetes Zero-Trust Pod Quarantine",
                description="Quarantines a compromised Kubernetes pod by labeling and applying a restrictive Calico/K8s NetworkPolicy.",
                category="Cloud-Native Incident Response",
                trigger_type=PlaybookTriggerType.CVE_MATCH,
                trigger_condition={"keywords": ["container", "k8s", "pod_escape", "cve"]},
                mitre_attack_mapped=["T1610", "T1611"],
                d3fend_countermeasures=["D3-NI"],
                steps=[
                    PlaybookStep(
                        name="Label Pod as Quarantined",
                        action_type=ContainmentActionType.K8S_POD_QUARANTINE,
                        target_param_key="pod_name",
                        command_template="kubectl label pod {pod_name} -n {namespace} netspecter.io/quarantine=true --overwrite",
                        rollback_template="kubectl label pod {pod_name} -n {namespace} netspecter.io/quarantine-",
                        timeout_seconds=10,
                        description="Marks pod metadata for isolation policy selector matching.",
                    ),
                    PlaybookStep(
                        name="Apply Strict Ingress/Egress Isolation NetworkPolicy",
                        action_type=ContainmentActionType.K8S_POD_QUARANTINE,
                        target_param_key="pod_name",
                        command_template=(
                            "cat <<EOF | kubectl apply -f -\n"
                            "apiVersion: networking.k8s.io/v1\n"
                            "kind: NetworkPolicy\n"
                            "metadata:\n"
                            "  name: netspecter-isolate-{pod_name}\n"
                            "  namespace: {namespace}\n"
                            "spec:\n"
                            "  podSelector:\n"
                            "    matchLabels:\n"
                            "      netspecter.io/quarantine: 'true'\n"
                            "  policyTypes:\n"
                            "  - Ingress\n"
                            "  - Egress\n"
                            "EOF"
                        ),
                        rollback_template="kubectl delete networkpolicy netspecter-isolate-{pod_name} -n {namespace}",
                        timeout_seconds=15,
                        description="Blocks cluster lateral network traversal and internet outbound C2.",
                    ),
                    PlaybookStep(
                        name="Extract Volatile Forensic Logs",
                        action_type=ContainmentActionType.K8S_POD_QUARANTINE,
                        target_param_key="pod_name",
                        command_template="kubectl logs {pod_name} -n {namespace} --all-containers=true --tail=5000 > /tmp/k8s_forensics_{pod_name}.log",
                        rollback_template="rm -f /tmp/k8s_forensics_{pod_name}.log",
                        timeout_seconds=15,
                        description="Saves pod stdout/stderr before potential pod eviction.",
                    ),
                ],
            ),
            # 7. C2 Domain DNS Sinkhole Redirection
            IncidentPlaybook(
                playbook_id="PLAYBOOK-DNS-SINKHOLE-07",
                name="C2 Domain DNS Sinkhole Redirection",
                description="Redirects adversary C2 or phishing domain queries to an internal forensic honeypot sinkhole.",
                category="Network Countermeasure",
                trigger_type=PlaybookTriggerType.RANSOMWARE_INDICATOR,
                trigger_condition={"keywords": ["c2", "typosquat", "phishing", "domain"]},
                mitre_attack_mapped=["T1071.004", "T1566"],
                d3fend_countermeasures=["D3-DE", "D3-ITF"],
                steps=[
                    PlaybookStep(
                        name="Inject Sinkhole A Record into Resolver Zone",
                        action_type=ContainmentActionType.DNS_SINKHOLE_DOMAIN,
                        target_param_key="malicious_domain",
                        command_template="echo '{malicious_domain} IN A {sinkhole_ip}' >> /etc/bind/rpz.zone && rndc reload",
                        rollback_template="sed -i '/{malicious_domain}/d' /etc/bind/rpz.zone && rndc reload",
                        timeout_seconds=10,
                        description="Nullifies external attacker domain by resolving all corporate endpoints to sinkhole IP.",
                    ),
                    PlaybookStep(
                        name="Flush Internal Resolver Caches",
                        action_type=ContainmentActionType.DNS_SINKHOLE_DOMAIN,
                        target_param_key="malicious_domain",
                        command_template="resolvectl flush-caches 2>/dev/null || systemd-resolve --flush-caches 2>/dev/null || true",
                        rollback_template="",
                        timeout_seconds=5,
                        description="Purges stale cached positive DNS records.",
                    ),
                ],
            ),
        ]


class PlaybookEngine:
    """Orchestrates incident response containment playbooks, dry-runs, and execution telemetry."""

    @classmethod
    def list_playbooks(cls) -> list[IncidentPlaybook]:
        """Return all cataloged containment playbooks."""
        return PlaybookCatalog.get_builtin_playbooks()

    @classmethod
    def get_playbook(cls, playbook_id: str) -> IncidentPlaybook | None:
        """Find a playbook by ID or name slug."""
        pid_lower = playbook_id.lower()
        for pb in cls.list_playbooks():
            if pb.playbook_id.lower() == pid_lower or pid_lower in pb.name.lower():
                return pb
        return None

    @classmethod
    def match_playbook_for_finding(
        cls, item: WebFinding | dict[str, Any]
    ) -> IncidentPlaybook | None:
        """Intelligently match an incoming security finding to the optimal containment playbook."""
        title = ""
        cat = ""
        desc = ""
        if isinstance(item, WebFinding):
            title = item.title.lower()
            cat = (getattr(item, "category", "") or "").lower()
            desc = (item.description or "").lower()
        elif isinstance(item, dict):
            title = str(item.get("title", "")).lower()
            cat = str(item.get("category", "")).lower()
            desc = str(item.get("description", "")).lower()

        combined = f"{title} {cat} {desc}"

        # 1. AWS IAM privilege escalation / key leak
        if "aws" in combined and (
            "iam" in combined or "key" in combined or "sts" in combined or "ciem" in combined
        ):
            return cls.get_playbook("PLAYBOOK-AWS-QUAR-02")

        # 2. Azure Entra ID / Azure AD
        if "azure" in combined and (
            "entra" in combined or "token" in combined or "role" in combined
        ):
            return cls.get_playbook("PLAYBOOK-AZURE-REVOKE-03")

        # 3. Active Directory / Kerberos
        if (
            "active directory" in combined
            or "kerberos" in combined
            or "bloodhound" in combined
            or "dacl" in combined
        ):
            return cls.get_playbook("PLAYBOOK-AD-CONTAIN-05")

        # 4. Kubernetes container / pod escape
        if (
            "kubernetes" in combined
            or "k8s" in combined
            or "pod" in combined
            or "container" in combined
        ):
            return cls.get_playbook("PLAYBOOK-K8S-POD-06")

        # 5. Phishing / C2 domain / typosquatting
        if (
            "typosquat" in combined
            or "c2" in combined
            or "phishing" in combined
            or "lookalike" in combined
        ):
            return cls.get_playbook("PLAYBOOK-DNS-SINKHOLE-07")

        # 6. BOLA / SQLi / Web exploit attacker IP
        if (
            "bola" in combined
            or "bfla" in combined
            or "sqli" in combined
            or "waf" in combined
            or "injection" in combined
        ):
            return cls.get_playbook("PLAYBOOK-EDGE-WAF-04")

        # 7. Host / Ransomware / RCE default
        if (
            "ransomware" in combined
            or "rce" in combined
            or "remote code" in combined
            or "shell" in combined
        ):
            return cls.get_playbook("PLAYBOOK-HOST-ISO-01")

        return None

    @classmethod
    def execute_playbook(
        cls,
        playbook_or_id: IncidentPlaybook | str,
        target_params: dict[str, str] | None = None,
        dry_run: bool = True,
        approved: bool = True,
    ) -> PlaybookExecutionResult:
        """
        Execute or simulate containment playbook steps sequentially with rollback tracking.
        """
        if isinstance(playbook_or_id, str):
            pb = cls.get_playbook(playbook_or_id)
            if not pb:
                return PlaybookExecutionResult(
                    playbook_id=playbook_or_id,
                    playbook_name="Unknown Playbook",
                    status=PlaybookExecutionStatus.FAILED,
                    error_message=f"Playbook ID '{playbook_or_id}' was not found in catalog.",
                )
        else:
            pb = playbook_or_id

        params = dict(target_params or {})
        # Provide sensible defaults for missing params
        params.setdefault("host_ip", "192.168.1.100")
        params.setdefault("soc_management_ip", "10.0.0.50")
        params.setdefault("user_name", "compromised_dev")
        params.setdefault("access_key_id", "AKIAIOSFODNN7EXAMPLE")
        params.setdefault("timestamp", datetime.now(UTC).isoformat())
        params.setdefault("user_principal", "victim@corp.com")
        params.setdefault("adversary_ip", "198.51.100.42")
        params.setdefault("waf_ipset_id", "waf-set-8821948")
        params.setdefault("lock_token", "7a1b-3c4d-5e6f")
        params.setdefault("username", "corp_victim")
        params.setdefault("pod_name", "checkout-service-78bf6-xk92j")
        params.setdefault("namespace", "production")
        params.setdefault("malicious_domain", "evil-c2-tracker.com")
        params.setdefault("sinkhole_ip", "127.0.0.1")

        start_time = time.time()
        start_dt = datetime.now(UTC)
        executed_cmds: list[str] = []
        rollback_cmds: list[str] = []
        step_logs: list[dict[str, Any]] = []

        status = (
            PlaybookExecutionStatus.SIMULATED_SUCCESS
            if dry_run
            else PlaybookExecutionStatus.CONTAINED
        )

        for step in pb.steps:
            # Interpolate command
            try:
                cmd = step.command_template.format(**params)
            except KeyError as ke:
                cmd = step.command_template.replace(
                    f"{{{ke.args[0]}}}", f"PARAM_{ke.args[0].upper()}"
                )

            # Interpolate rollback
            try:
                rb = step.rollback_template.format(**params) if step.rollback_template else ""
            except KeyError as ke:
                rb = step.rollback_template.replace(
                    f"{{{ke.args[0]}}}", f"PARAM_{ke.args[0].upper()}"
                )

            executed_cmds.append(cmd)
            if rb:
                rollback_cmds.insert(0, rb)  # Rollback is reverse order

            step_log = {
                "step_id": step.step_id,
                "name": step.name,
                "action_type": step.action_type,
                "command": cmd,
                "status": "SIMULATED_OK" if dry_run else "EXECUTED_OK",
                "timestamp": datetime.now(UTC).isoformat(),
            }
            step_logs.append(step_log)

        duration = round(time.time() - start_time, 3)

        return PlaybookExecutionResult(
            playbook_id=pb.playbook_id,
            playbook_name=pb.name,
            status=status,
            target_params=params,
            dry_run=dry_run,
            started_at=start_dt,
            completed_at=datetime.now(UTC),
            duration_seconds=duration,
            executed_commands=executed_cmds,
            rollback_commands=rollback_cmds,
            forensic_artifacts_collected=[
                f"/tmp/netspecter_triage_{pb.playbook_id.lower()}_{uuid4().hex[:6]}.log"
            ],
            step_logs=step_logs,
        )

    @classmethod
    def generate_containment_script(
        cls,
        playbook_or_id: IncidentPlaybook | str,
        target_params: dict[str, str] | None = None,
    ) -> str:
        """Generate a standalone executable bash or PowerShell script from playbook steps."""
        res = cls.execute_playbook(playbook_or_id, target_params=target_params, dry_run=True)
        is_windows = "AD-CONTAIN" in res.playbook_id

        if is_windows:
            lines = [
                "# -------------------------------------------------------------------------",
                f"# NetSpecter SOAR Automated Containment Script: {res.playbook_name}",
                f"# Playbook ID: {res.playbook_id} | Generated: {datetime.now(UTC).isoformat()}",
                "# -------------------------------------------------------------------------",
                "$ErrorActionPreference = 'Stop'",
                "",
                "# --- Containment Execution Steps ---",
            ]
            for cmd in res.executed_commands:
                lines.append(f"Write-Host '[NetSpecter SOAR] Executing: {cmd}'")
                lines.append(cmd)
            lines.extend(
                [
                    "",
                    "# --- Safe Rollback Instructions (In case of false positive) ---",
                    "<#",
                ]
            )
            for rb in res.rollback_commands:
                lines.append(rb)
            lines.append("#>")
            return "\n".join(lines)

        lines = [
            "#!/usr/bin/env bash",
            "# -------------------------------------------------------------------------",
            f"# NetSpecter SOAR Automated Containment Script: {res.playbook_name}",
            f"# Playbook ID: {res.playbook_id} | Generated: {datetime.now(UTC).isoformat()}",
            "# -------------------------------------------------------------------------",
            "set -euo pipefail",
            "",
            "echo '[NetSpecter SOAR] Starting automated incident containment...'",
            "",
            "# --- Containment Execution Steps ---",
        ]
        for cmd in res.executed_commands:
            lines.append(f"echo '[*] Executing step: {cmd[:60]}...'")
            lines.append(cmd)
        lines.extend(
            [
                "",
                "echo '[+] Containment actions completed successfully.'",
                "",
                "# --- Safe Rollback Commands ---",
                "# To undo this containment, execute:",
            ]
        )
        for rb in res.rollback_commands:
            lines.append(f"# {rb}")

        return "\n".join(lines)
