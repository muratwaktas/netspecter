"""
NetSpecter Lateral Movement & Pivoting Simulation Engine.
Models multi-tier network segmentation, calculates valid lateral hops,
generates EDR/Sysmon/SIEM detection footprints, and maps MITRE ATT&CK TTPs.
"""

from __future__ import annotations

from typing import Any

from netspecter.c2.models import (
    BeaconInstance,
    EdrTelemetryFootprint,
    HostZone,
    LateralHopStep,
    LateralMovementPlan,
    LateralTechnique,
)
from netspecter.core.models import NetSpecterReport

# Catalog of realistic EDR footprints by technique
TECHNIQUE_FOOTPRINTS: dict[LateralTechnique, dict[str, Any]] = {
    LateralTechnique.SSH_KEY_HOP: {
        "name": "SSH Private Key Hop & Remote Shell",
        "sysmon_ids": [1, 3],
        "windows_ids": [],
        "process": "/usr/sbin/sshd -> bash",
        "network": "TCP 22 (SSH Encrypted Tunnel)",
        "risk": "Low (Stealthy)",
        "mitre_id": "T1021.004",
        "mitre_name": "Remote Services: SSH",
        "prob": 0.90,
    },
    LateralTechnique.WINRM_EXEC: {
        "name": "WinRM PowerShell Remote Execution",
        "sysmon_ids": [1, 3],
        "windows_ids": [4624, 4672],
        "process": "wsmprovhost.exe -> powershell.exe -NonInteractive",
        "network": "TCP 5985/5986 (HTTP/HTTPS WinRM)",
        "risk": "Medium (Detectable)",
        "mitre_id": "T1021.006",
        "mitre_name": "Remote Services: Windows Remote Management",
        "prob": 0.85,
    },
    LateralTechnique.WMI_EXEC: {
        "name": "WMI Remote Process Invocation",
        "sysmon_ids": [1, 3, 11],
        "windows_ids": [4624],
        "process": "WmiPrvSE.exe -> cmd.exe /c whoami",
        "network": "TCP 135, Dynamic RPC Ports",
        "risk": "Medium (Detectable)",
        "mitre_id": "T1047",
        "mitre_name": "Windows Management Instrumentation",
        "prob": 0.80,
    },
    LateralTechnique.SMB_PSEXEC: {
        "name": "SMB Service Creation (PsExec Style)",
        "sysmon_ids": [1, 3, 7, 13],
        "windows_ids": [4624, 4672, 7045],
        "process": "services.exe -> PSEXESVC.exe -> cmd.exe",
        "network": "TCP 445 (SMB Admin Share IPC$ / ADMIN$)",
        "risk": "High (Noisy)",
        "mitre_id": "T1021.002",
        "mitre_name": "Remote Services: SMB/Windows Admin Shares",
        "prob": 0.75,
    },
    LateralTechnique.PASS_THE_HASH: {
        "name": "Pass-the-Hash NTLM Authentication",
        "sysmon_ids": [10],
        "windows_ids": [4624, 4672],
        "process": "lsass.exe memory injection / Sekurlsa",
        "network": "TCP 445 (NTLMSSP Auth, KeyLength=0)",
        "risk": "Medium (Detectable)",
        "mitre_id": "T1550.002",
        "mitre_name": "Use Alternate Authentication Material: Pass the Hash",
        "prob": 0.82,
    },
    LateralTechnique.PASS_THE_TICKET: {
        "name": "Pass-the-Ticket Kerberos TGT Abuse",
        "sysmon_ids": [10],
        "windows_ids": [4768, 4769],
        "process": "KrbInject -> Kerberos TGS Request",
        "network": "TCP 88 (Kerberos AS-REQ / TGS-REQ)",
        "risk": "Low (Stealthy)",
        "mitre_id": "T1550.003",
        "mitre_name": "Use Alternate Authentication Material: Pass the Ticket",
        "prob": 0.88,
    },
    LateralTechnique.SOCKS_TUNNEL: {
        "name": "SOCKS5 Pivoting Tunnel Across Zone Boundary",
        "sysmon_ids": [3],
        "windows_ids": [],
        "process": "chisel client / ligolo-ng / revsocks",
        "network": "TCP Outbound Reverse Pivot (Port 443/8443)",
        "risk": "Low (Stealthy)",
        "mitre_id": "T1090.002",
        "mitre_name": "Proxy: External/Internal Network SOCKS Tunnel",
        "prob": 0.95,
    },
}


class LateralEngine:
    """Computes lateral movement paths and generates defensive telemetry matrix."""

    @classmethod
    def get_footprint(cls, technique: LateralTechnique) -> EdrTelemetryFootprint:
        """Retrieves strongly typed EDR footprint for given technique."""
        meta = TECHNIQUE_FOOTPRINTS.get(
            technique, TECHNIQUE_FOOTPRINTS[LateralTechnique.SSH_KEY_HOP]
        )
        return EdrTelemetryFootprint(
            sysmon_event_ids=list(meta["sysmon_ids"]),
            windows_event_ids=list(meta["windows_ids"]),
            process_spawned=str(meta["process"]),
            network_indicator=str(meta["network"]),
            detection_risk=str(meta["risk"]),
            mitre_technique_id=str(meta["mitre_id"]),
            mitre_technique_name=str(meta["mitre_name"]),
        )

    @classmethod
    def build_enterprise_lateral_plan(
        cls,
        entry_beacon: BeaconInstance,
        target_objective: str = "Active Directory Domain Controller (DC01)",
        report: NetSpecterReport | None = None,
    ) -> LateralMovementPlan:
        """
        Synthesizes an end-to-end multi-hop adversary trajectory from entry beacon to crown jewel.
        """
        hops: list[LateralHopStep] = []

        # Hop 1: Pivot from Perimeter DMZ to Internal Application Cluster via SOCKS5 Tunnel
        fp_tunnel = cls.get_footprint(LateralTechnique.SOCKS_TUNNEL)
        step_1 = LateralHopStep(
            step_number=1,
            source_host=entry_beacon.hostname,
            target_host="app-internal.corp.internal",
            source_zone=entry_beacon.zone,
            target_zone=HostZone.INTERNAL_APP_SERVER,
            technique=LateralTechnique.SOCKS_TUNNEL,
            technique_name="Encrypted Reverse SOCKS5 Tunnel",
            required_credentials="Compromised DMZ Web Server Foothold",
            edr_footprint=fp_tunnel,
            success_probability=0.95,
            estimated_noise_level="Stealthy",
            notes="Establishes encrypted reverse TCP tunnel to bypass inbound firewall boundaries.",
        )
        hops.append(step_1)

        # Hop 2: Pivot from Internal App Server to Member Server via WinRM or SSH
        # If Linux host detected or default
        use_winrm = True
        if report and any("linux" in (h.hostname or "").lower() for h in report.hosts):
            use_winrm = False

        if use_winrm:
            fp_winrm = cls.get_footprint(LateralTechnique.WINRM_EXEC)
            step_2 = LateralHopStep(
                step_number=2,
                source_host="app-internal.corp.internal",
                target_host="admin-workstation.corp.internal",
                source_zone=HostZone.INTERNAL_APP_SERVER,
                target_zone=HostZone.CORPORATE_WORKSTATION,
                technique=LateralTechnique.WINRM_EXEC,
                technique_name="WinRM PowerShell Remote Invocation",
                required_credentials="Domain Service Account (svc_deploy)",
                edr_footprint=fp_winrm,
                success_probability=0.85,
                estimated_noise_level="Detectable",
                notes="Executes non-interactive PowerShell script block over port 5985 to dump LSA secrets.",
            )
        else:
            fp_ssh = cls.get_footprint(LateralTechnique.SSH_KEY_HOP)
            step_2 = LateralHopStep(
                step_number=2,
                source_host="app-internal.corp.internal",
                target_host="jump-bastion.corp.internal",
                source_zone=HostZone.INTERNAL_APP_SERVER,
                target_zone=HostZone.CORPORATE_WORKSTATION,
                technique=LateralTechnique.SSH_KEY_HOP,
                technique_name="SSH Key Reuse Jump",
                required_credentials="Harvested id_rsa Private Key",
                edr_footprint=fp_ssh,
                success_probability=0.90,
                estimated_noise_level="Stealthy",
                notes="Reuses harvested SSH keys to authenticate to internal administrative bastion.",
            )
        hops.append(step_2)

        # Hop 3: Privilege Escalation & Domain Controller Compromise via Pass-the-Hash / Pass-the-Ticket
        fp_pth = cls.get_footprint(LateralTechnique.PASS_THE_HASH)
        step_3 = LateralHopStep(
            step_number=3,
            source_host=hops[-1].target_host,
            target_host="dc01.corp.internal",
            source_zone=HostZone.CORPORATE_WORKSTATION,
            target_zone=HostZone.ACTIVE_DIRECTORY_CORE,
            technique=LateralTechnique.PASS_THE_HASH,
            technique_name="Pass-the-Hash SMB Admin Takeover",
            required_credentials="Extracted Domain Admin NTLM Hash (da_admin)",
            edr_footprint=fp_pth,
            success_probability=0.82,
            estimated_noise_level="Detectable",
            notes="Leverages extracted Domain Admin NTLM hash over SMB to gain SYSTEM shell on DC01.",
        )
        hops.append(step_3)

        # Calculate cumulative metrics
        cum_stealth = 1.0
        for h in hops:
            weight = (
                0.95
                if h.estimated_noise_level == "Stealthy"
                else (0.75 if h.estimated_noise_level == "Detectable" else 0.40)
            )
            cum_stealth *= weight

        det_prob = round(1.0 - cum_stealth, 2)

        soc_alerts = [
            "EDR: Process Created via WsmProvHost.exe (Sysmon Event ID 1)",
            "SIEM: Network Logon with Explicit Credentials (Event ID 4624 Type 3)",
            "Active Directory: High-Privilege Account Logon from Non-Standard Subnet",
            "Zeek: Outbound SOCKS Tunnel Long-Lived Connection Pattern",
        ]

        narrative = (
            f"Adversary pivots from initial foothold on '{entry_beacon.hostname}' ({entry_beacon.zone.value}) "
            f"through {len(hops)} coordinated lateral hops to achieve total compromise of '{target_objective}'. "
            f"Primary choke point isolation on Hop #1 (Network Zone Segmentation) completely severs the attack path."
        )

        return LateralMovementPlan(
            target_objective=target_objective,
            entry_beacon=entry_beacon,
            hops=hops,
            total_hops=len(hops),
            cumulative_stealth_score=round(cum_stealth, 2),
            detection_probability=det_prob,
            anticipated_soc_alerts=soc_alerts,
            narrative=narrative,
        )
