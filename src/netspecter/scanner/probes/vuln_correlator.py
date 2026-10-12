"""
NetSpecter Known Vulnerability & CVE Correlator.
Maps service products, protocol versions, and configuration flags to high-impact CVEs
(e.g., RegreSSHion, Apache Path Traversal, Open Redis, SMBv1 EternalBlue, BlueKeep).
"""

from __future__ import annotations

import re
from typing import Any

from netspecter.core.models import RiskSeverity, WebFinding


def correlate_service_cves(
    service_name: str,
    product: str | None,
    version: str | None,
    target_ip: str,
    port: int,
    metadata: dict[str, Any] | None = None,
) -> tuple[list[str], list[WebFinding]]:
    """
    Evaluates detected service details against high-confidence vulnerability rules.

    Returns:
        tuple[list[str], list[WebFinding]]:
            - List of identified CVE IDs (e.g. ['CVE-2024-6387'])
            - List of generated WebFinding instances ready for reporting.
    """
    cves: list[str] = []
    findings: list[WebFinding] = []
    meta = metadata or {}
    product_str = (product or "").lower()
    version_str = (version or "").lower()

    # 1. OpenSSH: RegreSSHion (CVE-2024-6387)
    if "openssh" in product_str or service_name.lower() == "ssh":
        m = re.search(r"(\d+\.\d+)(?:p(\d+))?", version_str)
        if m:
            major_minor = float(m.group(1))
            patch_num = int(m.group(2)) if m.group(2) else 0

            # Vulnerable versions: 8.5p1 up to 9.7p1 (fixed in 9.8p1)
            is_vuln_regresshion = False
            if 8.5 <= major_minor < 9.8:
                is_vuln_regresshion = True
            elif major_minor == 9.8 and patch_num == 0:
                pass  # Fixed in 9.8p1

            if is_vuln_regresshion:
                cve_id = "CVE-2024-6387"
                cves.append(cve_id)
                findings.append(
                    WebFinding(
                        category="Network Vulnerability - Remote Code Execution",
                        title=f"OpenSSH RegreSSHion RCE Vulnerability ({cve_id}) on Port {port}",
                        severity=RiskSeverity.HIGH,
                        endpoint=f"{target_ip}:{port}",
                        description=(
                            f"OpenSSH {version} is vulnerable to a signal handler race condition in sshd (RegreSSHion), "
                            "allowing unauthenticated remote attackers to execute arbitrary code with root privileges on Linux."
                        ),
                        evidence=f"Detected OpenSSH Version: {version} on {target_ip}:{port}",
                        remediation="Upgrade OpenSSH to version 9.8p1 or newer immediately, or set 'LoginGraceTime 0' as mitigation.",
                        cwe_id="CWE-362",
                        owasp_tag="A06:2021-Vulnerable and Outdated Components",
                    )
                )

    # 2. Apache HTTP Server: Path Traversal & RCE (CVE-2021-41773 & CVE-2021-42013)
    if "apache" in product_str and "tomcat" not in product_str:
        if version_str in ("2.4.49", "2.4.50"):
            cve_id = "CVE-2021-41773"
            cves.extend(["CVE-2021-41773", "CVE-2021-42013"])
            findings.append(
                WebFinding(
                    category="Network Vulnerability - Path Traversal & RCE",
                    title=f"Apache HTTP Server Path Traversal & RCE ({cve_id}) on Port {port}",
                    severity=RiskSeverity.CRITICAL,
                    endpoint=f"{target_ip}:{port}",
                    description=(
                        f"Apache HTTP Server {version} contains a critical path traversal vulnerability allowing "
                        "unauthenticated file reading and remote code execution if mod_cgi is enabled."
                    ),
                    evidence=f"Detected Apache HTTP Server Version: {version}",
                    remediation="Upgrade Apache HTTP Server to version 2.4.51 or higher.",
                    cwe_id="CWE-22",
                    owasp_tag="A06:2021-Vulnerable and Outdated Components",
                )
            )

    # 3. Redis: Unauthenticated Public Datastore (CWE-306)
    if service_name.lower() == "redis":
        if meta.get("auth_required") is False or meta.get("unauthenticated_access") is True:
            cves.append("CWE-306")
            findings.append(
                WebFinding(
                    category="Security Misconfiguration - Unauthenticated Database",
                    title=f"Unauthenticated Redis Datastore Exposed on Port {port}",
                    severity=RiskSeverity.CRITICAL,
                    endpoint=f"{target_ip}:{port}",
                    description=(
                        "Redis server accepts commands without requiring authentication. "
                        "Attackers can read, overwrite, flush in-memory data, or gain remote command execution via crontab / ssh keys."
                    ),
                    evidence=f"Redis responded to unauthenticated PING/COMMAND on {target_ip}:{port}",
                    remediation="Enable 'requirepass' in redis.conf and bind Redis exclusively to 127.0.0.1 or VPC internal interfaces.",
                    cwe_id="CWE-306",
                    owasp_tag="A01:2021-Broken Access Control",
                )
            )

    # 4. SMBv1 Protocol Enabled: EternalBlue Risk (MS17-010 / CVE-2017-0144)
    if service_name.lower() in ("smb", "microsoft-ds") or port in (445, 139):
        if meta.get("smbv1_enabled") is True or "smb 1" in meta.get("dialect", "").lower():
            cve_id = "CVE-2017-0144"
            cves.append(cve_id)
            findings.append(
                WebFinding(
                    category="Network Vulnerability - Deprecated Protocol",
                    title=f"SMBv1 Protocol Enabled on Port {port} (MS17-010 EternalBlue Risk)",
                    severity=RiskSeverity.HIGH,
                    endpoint=f"{target_ip}:{port}",
                    description=(
                        "Target host supports legacy SMBv1 protocol negotiation. "
                        "SMBv1 is severely deprecated, lacks modern encryption, and is vulnerable to MS17-010 (EternalBlue) wormable exploits."
                    ),
                    evidence=f"SMBv1 dialect successfully negotiated on {target_ip}:{port}",
                    remediation="Disable SMBv1 globally in Windows Features or smb.conf ('server min protocol = SMB2').",
                    cwe_id="CWE-326",
                    owasp_tag="A06:2021-Vulnerable and Outdated Components",
                )
            )

    # 5. RDP Without NLA (Network Level Authentication) - BlueKeep Risk (CVE-2019-0708)
    if service_name.lower() == "rdp" or port == 3389:
        if meta.get("nla_supported") is False:
            cve_id = "CVE-2019-0708"
            cves.append(cve_id)
            findings.append(
                WebFinding(
                    category="Network Vulnerability - Authentication Architecture",
                    title=f"RDP Service Lacks Network Level Authentication (NLA) on Port {port}",
                    severity=RiskSeverity.HIGH,
                    endpoint=f"{target_ip}:{port}",
                    description=(
                        "Remote Desktop Protocol (RDP) allows pre-authentication TCP sessions without NLA. "
                        "Pre-NLA RDP exposures are vulnerable to brute-force attacks and unauthenticated memory corruption exploits (e.g. BlueKeep CVE-2019-0708)."
                    ),
                    evidence=f"RDP negotiation returned standard RDP security without CredSSP/NLA on {target_ip}:{port}",
                    remediation="Enforce 'Require computers to use Network Level Authentication' in Windows System Remote settings.",
                    cwe_id="CWE-306",
                    owasp_tag="A07:2021-Identification and Authentication Failures",
                )
            )

    # 6. vsftpd 2.3.4 Backdoor (CVE-2011-2523)
    if "vsftpd" in product_str and "2.3.4" in version_str:
        cve_id = "CVE-2011-2523"
        cves.append(cve_id)
        findings.append(
            WebFinding(
                category="Network Vulnerability - Backdoor",
                title=f"vsftpd 2.3.4 Backdoored Release Detected on Port {port}",
                severity=RiskSeverity.CRITICAL,
                endpoint=f"{target_ip}:{port}",
                description="The detected vsftpd version matches the famous 2011 backdoor archive that binds a root shell on TCP port 6200 when a smiley face is sent.",
                evidence=f"vsftpd version 2.3.4 detected on {target_ip}:{port}",
                remediation="Upgrade vsftpd to the latest release immediately.",
                cwe_id="CWE-506",
                owasp_tag="A06:2021-Vulnerable and Outdated Components",
            )
        )

    return cves, findings
