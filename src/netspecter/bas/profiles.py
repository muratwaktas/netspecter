"""
NetSpecter Adversary Threat Actor Profiles.
Defines real-world Advanced Persistent Threat (APT) and cybercrime group profiles
with their real-world kill-chain technique sequences and operational characteristics.
"""

from __future__ import annotations

from netspecter.bas.models import AdversaryProfile

ADVERSARY_PROFILES: dict[str, AdversaryProfile] = {
    "apt29": AdversaryProfile(
        actor_id="apt29",
        name="APT29 (Cozy Bear / Nobelium)",
        aliases=["Cozy Bear", "Nobelium", "Midnight Blizzard", "The Dukes"],
        origin="Russian Foreign Intelligence Service (SVR)",
        description=(
            "State-sponsored cyber espionage group active since at least 2008. Specializes in stealthy, "
            "long-term intelligence gathering, supply chain compromises, cloud token theft, and advanced "
            "in-memory execution to evade endpoint detection."
        ),
        motivation="Geopolitical Cyber Espionage & Intelligence Gathering",
        target_sectors=["Government", "Defense", "Think Tanks", "Cloud Providers", "Technology"],
        sophistication="STATE_SPONSORED_ADVANCED",
        ordered_technique_ids=[
            "T1595.002",  # Recon: Active scanning
            "T1190",  # Initial Access: Exploit public app
            "T1078.004",  # Initial Access: Cloud accounts
            "T1059.001",  # Execution: PowerShell
            "T1027",  # Defense Evasion: Obfuscation
            "T1055",  # Defense Evasion / PrivEsc: Process injection
            "T1003.001",  # Credential Access: LSASS dumping
            "T1082",  # Discovery: System info
            "T1021.004",  # Lateral Movement: SSH
            "T1005",  # Collection: Data from local system
            "T1071.001",  # C2: Web protocols
            "T1567.002",  # Exfiltration: Cloud storage
        ],
    ),
    "fin7": AdversaryProfile(
        actor_id="fin7",
        name="FIN7 (Carbanak / Sangria Tempest)",
        aliases=["Carbanak", "Navigator Group", "Sangria Tempest", "ELBRUS"],
        origin="Eastern European Financially Motivated Cybercrime Syndicate",
        description=(
            "Sophisticated financially-motivated cybercrime syndicate operating since 2015. Notable for highly "
            "structured corporate fronts, weaponized office documents, living-off-the-land Windows binaries (WMI/PowerShell), "
            "and extensive POS/payment card exfiltration."
        ),
        motivation="Direct Financial Extortion & Cardholder Data Theft",
        target_sectors=[
            "Retail",
            "Hospitality",
            "Restaurant Franchises",
            "Banking & Payment Processors",
        ],
        sophistication="ORGANIZED_CRIME",
        ordered_technique_ids=[
            "T1592.002",  # Recon: Host software fingerprinting
            "T1190",  # Initial Access: Web application flaw
            "T1059.001",  # Execution: PowerShell
            "T1047",  # Execution: WMI
            "T1562.001",  # Defense Evasion: Disable tools
            "T1552.001",  # Credential Access: Credentials in files
            "T1082",  # Discovery: System info
            "T1021.002",  # Lateral Movement: SMB Admin shares
            "T1005",  # Collection: Local documents & cardholder data
            "T1071.001",  # C2: HTTP/HTTPS beaconing
            "T1048.003",  # Exfiltration: DNS / Alternative protocol
        ],
    ),
    "sandworm": AdversaryProfile(
        actor_id="sandworm",
        name="Sandworm (APT44 / Voodoo Bear)",
        aliases=["APT44", "Voodoo Bear", "TeleBots", "BlackEnergy Group", "Seashell Blizzard"],
        origin="Russian Main Intelligence Directorate (GRU Unit 74455)",
        description=(
            "Aggressive military cyber warfare unit responsible for high-impact destructive attacks against "
            "critical infrastructure, energy grids, and government operations. Employs wipers, scheduled persistence, "
            "and rapid living-off-the-land Unix toolchains."
        ),
        motivation="State-Sponsored Sabotage & Critical Infrastructure Disruption",
        target_sectors=[
            "Energy & Utilities",
            "Telecommunications",
            "Government",
            "Transportation",
            "Media",
        ],
        sophistication="STATE_SPONSORED_ADVANCED",
        ordered_technique_ids=[
            "T1595.002",  # Recon: Port & vuln scanning
            "T1190",  # Initial Access: Edge appliance / VPN exploit
            "T1059.004",  # Execution: Unix shell
            "T1548.003",  # PrivEsc: Sudo abuse
            "T1053.003",  # Persistence: Cron job
            "T1562.001",  # Defense Evasion: Disable logging / firewall
            "T1046",  # Discovery: Internal network scan
            "T1021.004",  # Lateral Movement: SSH
            "T1490",  # Impact: Inhibit recovery
            "T1486",  # Impact: Data encrypted / wiped
        ],
    ),
    "lazarus": AdversaryProfile(
        actor_id="lazarus",
        name="Lazarus Group (APT38 / Hidden Cobra)",
        aliases=["APT38", "Hidden Cobra", "Zinc", "Labyrinth Chollima"],
        origin="Democratic People's Republic of Korea (RGB)",
        description=(
            "State-sponsored advanced threat group that carries out cryptocurrency heists, SWIFT financial fraud, "
            "and defense contractor espionage. Employs multi-stage loaders, encrypted C2 channels, and fast-flux relays."
        ),
        motivation="Foreign Currency Generation & Strategic Weapon System Espionage",
        target_sectors=[
            "Cryptocurrency & FinTech",
            "Aerospace & Defense",
            "Banking",
            "Nuclear Energy",
        ],
        sophistication="STATE_SPONSORED_ADVANCED",
        ordered_technique_ids=[
            "T1588.005",  # Resource Dev: Exploit acquisition
            "T1190",  # Initial Access: Exploit public-facing web app
            "T1059.001",  # Execution: PowerShell
            "T1027",  # Defense Evasion: Encrypted payload
            "T1055",  # Defense Evasion: Process injection
            "T1003.001",  # Credential Access: Memory dump
            "T1082",  # Discovery: System info
            "T1071.001",  # C2: Web protocols
            "T1573.002",  # C2: Encrypted channel (TLS)
            "T1048.003",  # Exfiltration: Alternative protocol
        ],
    ),
    "lockbit3": AdversaryProfile(
        actor_id="lockbit3",
        name="LockBit 3.0 (Ransomware Precursor)",
        aliases=["LockBit Black", "Bitwise Spider"],
        origin="Ransomware-as-a-Service (RaaS) Syndicate",
        description=(
            "Prolific, highly automated double-extortion ransomware syndicate. Specializes in rapid credential theft, "
            "automated Group Policy / SMB lateral movement, bulk file encryption, and anti-recovery wiper routines."
        ),
        motivation="Double Extortion Ransomware & Multi-Million Dollar Demands",
        target_sectors=["Healthcare", "Manufacturing", "Legal", "Education", "Financial Services"],
        sophistication="ORGANIZED_CRIME",
        ordered_technique_ids=[
            "T1133",  # Initial Access: External RDP / VPN gateway
            "T1078.004",  # Initial Access: Compromised account
            "T1059.001",  # Execution: PowerShell
            "T1543.003",  # Persistence: Service creation
            "T1562.001",  # Defense Evasion: Kill AV / Defender
            "T1003.001",  # Credential Access: LSASS dump
            "T1046",  # Discovery: Network scanning
            "T1021.002",  # Lateral Movement: SMB shares
            "T1560.001",  # Collection: Archive before extortion
            "T1567.002",  # Exfiltration: Cloud storage upload
            "T1490",  # Impact: Inhibit recovery (delete shadow copies)
            "T1486",  # Impact: Data encrypted for impact
        ],
    ),
    "full_spectrum": AdversaryProfile(
        actor_id="full_spectrum",
        name="Full Spectrum Enterprise Audit",
        aliases=["All-Tactics Baseline", "Full Enterprise CART"],
        origin="Automated Red Teaming Framework",
        description=(
            "Complete end-to-end Breach and Attack Simulation exercising all 14 MITRE ATT&CK Enterprise tactics "
            "to establish baseline SOC detection posture and regulatory compliance control validation."
        ),
        motivation="Comprehensive Security Posture Validation & Defense Engineering",
        target_sectors=["All Enterprise Environments"],
        sophistication="STATE_SPONSORED_ADVANCED",
        ordered_technique_ids=[
            "T1595.002",  # Reconnaissance
            "T1588.005",  # Resource Development
            "T1190",  # Initial Access
            "T1059.001",  # Execution
            "T1053.003",  # Persistence
            "T1548.003",  # Privilege Escalation
            "T1562.001",  # Defense Evasion
            "T1003.001",  # Credential Access
            "T1082",  # Discovery
            "T1021.002",  # Lateral Movement
            "T1005",  # Collection
            "T1071.001",  # Command & Control
            "T1048.003",  # Exfiltration
            "T1486",  # Impact
        ],
    ),
}


def get_profile(profile_id: str) -> AdversaryProfile | None:
    """Retrieve adversary profile by identifier."""
    return ADVERSARY_PROFILES.get(profile_id.lower())


def list_profiles() -> list[AdversaryProfile]:
    """List all supported adversary profiles."""
    return list(ADVERSARY_PROFILES.values())
