"""
NetSpecter Ransomware & Advanced Threat Actor (APT) Correlation Engine.
Maps identified target vulnerabilities directly to active cybercrime syndicates and extortion cartels.
"""

from __future__ import annotations

from netspecter.intel.models import RansomwareCampaign, ThreatIntelCorrelation

# Curated Intelligence Database of Global Ransomware Cartels
RANSOMWARE_CAMPAIGNS: list[RansomwareCampaign] = [
    RansomwareCampaign(
        actor_id="ACTOR-LOCKBIT-3",
        actor_name="LockBit 3.0 (LockBit Black)",
        aliases=["LockBit", "Bitwise Spider"],
        origin_region="Eastern Europe",
        target_sectors=["Manufacturing", "Healthcare", "Financial", "Government", "Technology"],
        primary_ttps=[
            "T1190: Exploit Public-Facing Application",
            "T1059.001: PowerShell Execution",
            "T1562.001: Impair Defenses - Disable Security Tools",
            "T1003: OS Credential Dumping",
            "T1486: Data Encrypted for Impact",
        ],
        weaponized_cves=[
            "CVE-2023-4966",  # Citrix Bleed
            "CVE-2023-0669",  # Fortra GoAnywhere
            "CVE-2023-27532",  # Veeam Backup
            "CVE-2021-44228",  # Log4Shell
            "CVE-2024-6387",  # OpenSSH regreSSHion
        ],
        ransom_notes_indicators=["README.txt", "lockbit.onion", "decryption_id"],
        extortion_tactics=["Triple Extortion (File Encryption, TOR Data Leak Site, DDoS Threat)"],
        summary=(
            "One of the most prolific and automated Ransomware-as-a-Service (RaaS) operations in the world, "
            "weaponizing public gateway CVEs within hours of public disclosure."
        ),
    ),
    RansomwareCampaign(
        actor_id="ACTOR-AKIRA",
        actor_name="Akira Ransomware",
        aliases=["Punk Spider"],
        origin_region="Transnational",
        target_sectors=[
            "Education",
            "Finance",
            "Legal",
            "Manufacturing",
            "Critical Infrastructure",
        ],
        primary_ttps=[
            "T1133: External Remote Services",
            "T1078: Valid Accounts (Compromised VPN credentials)",
            "T1490: Inhibit System Recovery (Volume Shadow Copy Deletion)",
            "T1021.002: SMB/Windows Admin Shares",
        ],
        weaponized_cves=[
            "CVE-2023-20269",  # Cisco ASA/FTD Zero-Day
            "CVE-2020-5753",  # SonicWall SonicOS
            "CVE-2023-27532",  # Veeam Backup
            "CVE-2024-4577",  # PHP CGI Argument Injection
        ],
        ransom_notes_indicators=["akira_readme.txt", "akira.onion"],
        extortion_tactics=[
            "Double Extortion (Exfiltration before encryption with custom C++ / Rust locker)"
        ],
        summary=(
            "Aggressive ransomware syndicate specializing in attacking edge firewalls, VPN concentrators, "
            "and hypervisor (ESXi) infrastructures."
        ),
    ),
    RansomwareCampaign(
        actor_id="ACTOR-CL0P",
        actor_name="Cl0p Ransomware Gang (FIN11 / TA505)",
        aliases=["FIN11", "TA505", "Lace Tempest"],
        origin_region="Eastern Europe",
        target_sectors=["Energy", "Healthcare", "Financial Services", "Retail", "Aviation"],
        primary_ttps=[
            "T1190: Exploit Public-Facing Application (MFT Zero-Day Chains)",
            "T1567.002: Exfiltration to Cloud Storage / Torrent",
            "T1048: Exfiltration Over Alternative Protocol",
        ],
        weaponized_cves=[
            "CVE-2023-34362",  # MOVEit Transfer SQLi / RCE
            "CVE-2021-27101",  # Accellion FTA
            "CVE-2023-0669",  # Fortra GoAnywhere MFT
            "CVE-2020-14882",  # Oracle WebLogic Auth Bypass
        ],
        ransom_notes_indicators=["ClopReadMe.txt", "santaclaus.onion"],
        extortion_tactics=["Pure Data Theft Extortion without encryption (Mass MOVEit campaigns)"],
        summary=(
            "Financially motivated threat group renowned for orchestrating global mass-exploitation campaigns "
            "targeting Enterprise Managed File Transfer (MFT) solutions."
        ),
    ),
    RansomwareCampaign(
        actor_id="ACTOR-BLACKCAT",
        actor_name="BlackCat / ALPHV",
        aliases=["ALPHV", "Noberus"],
        origin_region="Transnational",
        target_sectors=["Healthcare", "Insurance", "Pharmaceutical", "Technology"],
        primary_ttps=[
            "T1055: Process Injection",
            "T1003: OS Credential Dumping",
            "T1486: Data Encrypted for Impact (Modular Rust locker)",
            "T1190: Exploit Public-Facing Application",
        ],
        weaponized_cves=[
            "CVE-2022-47966",  # ManageEngine Remote Code Execution
            "CVE-2023-46805",  # Ivanti Connect Secure Auth Bypass
            "CVE-2021-40539",  # Zoho ManageEngine ADSelfService Plus
            "CVE-2021-41773",  # Apache HTTP Server Path Traversal
        ],
        ransom_notes_indicators=["RECOVER-YOUR-FILES.txt", "alphv.onion"],
        extortion_tactics=[
            "Searchable public data leak repository indexing stolen employee & customer PII"
        ],
        summary=(
            "Sophisticated Rust-based ransomware group with extensive affiliates, targeting enterprise domain controllers "
            "and mission-critical healthcare backbones."
        ),
    ),
    RansomwareCampaign(
        actor_id="ACTOR-RANSOMHUB",
        actor_name="RansomHub",
        aliases=["Cyclops"],
        origin_region="Transnational",
        target_sectors=["Government", "Financial", "Transportation", "Telecommunications"],
        primary_ttps=[
            "T1190: Exploit Public-Facing Application",
            "T1059.003: Windows Command Shell",
            "T1021.002: SMB Admin Shares",
            "T1562: Defense Evasion",
        ],
        weaponized_cves=[
            "CVE-2024-3400",  # Palo Alto Networks PAN-OS Command Injection
            "CVE-2024-1709",  # ConnectWise ScreenConnect Auth Bypass
            "CVE-2024-23897",  # Jenkins CLI Arbitrary File Read
            "CVE-2023-4966",  # Citrix Bleed
        ],
        ransom_notes_indicators=["HowToDecrypt.txt", "ransomhub.onion"],
        extortion_tactics=[
            "High-pressure auctioning of stolen corporate source code and credentials"
        ],
        summary=(
            "Emergent high-velocity ransomware collective absorbing former BlackCat and LockBit affiliates, "
            "prioritizing zero-day perimeter gateway exploits."
        ),
    ),
]


class RansomwareThreatEngine:
    """Enterprise engine correlating target vulnerabilities to active extortion campaigns."""

    def __init__(self, custom_campaigns: list[RansomwareCampaign] | None = None) -> None:
        self.campaigns = custom_campaigns or RANSOMWARE_CAMPAIGNS

    def get_all_campaigns(self) -> list[RansomwareCampaign]:
        """Returns all cataloged ransomware cartels and threat groups."""
        return self.campaigns

    def correlate_target_cves(
        self,
        target: str,
        detected_cve_ids: list[str],
        cisa_kev_ids: list[str] | None = None,
    ) -> ThreatIntelCorrelation:
        """
        Cross-references detected target CVEs against known ransomware weaponization matrices.
        Computes exposure score (0.0 to 10.0) and delivers urgent remediation directives.
        """
        cve_set = {c.strip().upper() for c in detected_cve_ids if c}
        kev_set = {k.strip().upper() for k in (cisa_kev_ids or []) if k}

        matched_actors: list[RansomwareCampaign] = []
        actively_targeted_cves: set[str] = set()

        for campaign in self.campaigns:
            campaign_cves = {c.upper() for c in campaign.weaponized_cves}
            overlap = cve_set.intersection(campaign_cves)
            if overlap:
                matched_actors.append(campaign)
                actively_targeted_cves.update(overlap)

        active_cves_list = sorted(actively_targeted_cves)
        active_kev_list = sorted(cve_set.intersection(kev_set))

        # Exposure Scoring Logic (0.0 to 10.0 scale)
        score = 0.0
        if matched_actors:
            score += 4.0  # Base penalty for being in crosshairs of active cartels
            score += min(len(matched_actors) * 1.5, 3.5)  # Multiple cartels targeting target
            score += min(len(actively_targeted_cves) * 1.0, 2.5)

        if active_kev_list:
            score = max(score, 7.5)  # Any CISA KEV automatically raises baseline to High/Critical
            score = min(score + 1.5, 10.0)

        score = round(min(score, 10.0), 1)

        # Formulate Urgency Directive
        if score >= 8.5:
            recommendation = (
                f"CRITICAL RED-ALERT: Target exhibits {len(actively_targeted_cves)} weaponized CVEs actively leveraged "
                f"by {len(matched_actors)} ransomware syndicates ({', '.join(a.actor_name for a in matched_actors)}). "
                "Immediate network isolation, firewall perimeter patching, and credential rotation required."
            )
        elif score >= 5.0:
            recommendation = (
                "HIGH EXPOSURE: Identified CVEs match known threat actor weaponization playbooks. "
                "Prioritize emergency patching windows within 24-48 hours."
            )
        elif detected_cve_ids:
            recommendation = (
                "MODERATE: Detected CVEs are not currently tracked in active automated ransomware campaigns, "
                "but standard patch management SLAs should be strictly maintained."
            )
        else:
            recommendation = "CLEAN: Zero vulnerabilities matching active ransomware cartels were detected on the monitored target."

        return ThreatIntelCorrelation(
            target=target,
            total_associated_threat_actors=len(matched_actors),
            matched_ransomware_groups=matched_actors,
            actively_targeted_cves=active_cves_list,
            cisa_kev_active_cves=active_kev_list,
            ransomware_exposure_score=score,
            urgency_recommendation=recommendation,
        )
