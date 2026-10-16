"""
NetSpecter Known Vulnerability & CVE Correlator.
Maps service products, protocol versions, and configuration flags to high-impact CVEs
(e.g., RegreSSHion, Apache Path Traversal, Ghostcat, Spring4Shell, Open Redis, SMBv1 EternalBlue, BlueKeep).
"""

from __future__ import annotations

import re
from typing import Any

from netspecter.core.models import RiskSeverity, WebFinding


def _parse_semver(version: str) -> tuple[int, int, int] | None:
    """Extract major, minor, patch integers from version strings like '2.4.49' or '1.14.0'."""
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", version)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)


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
    srv_name = (service_name or "").lower()
    semver = _parse_semver(version_str) if version_str else None

    # 1. OpenSSH: RegreSSHion (CVE-2024-6387)
    if "openssh" in product_str or srv_name == "ssh":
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

        # Apache HTTP/2 Rapid Reset (CVE-2023-44487)
        if semver and semver < (2, 4, 58) and version_str not in ("2.4.49", "2.4.50"):
            cve_id = "CVE-2023-44487"
            if cve_id not in cves:
                cves.append(cve_id)
                findings.append(
                    WebFinding(
                        category="Denial of Service - Resource Exhaustion",
                        title=f"Apache HTTP/2 Rapid Reset DoS ({cve_id}) on Port {port}",
                        severity=RiskSeverity.MEDIUM,
                        endpoint=f"{target_ip}:{port}",
                        description=(
                            f"Apache HTTP Server {version} is vulnerable to HTTP/2 Rapid Reset attacks, "
                            "where stream cancellation bursts cause CPU saturation and service disruption."
                        ),
                        evidence=f"Detected Apache HTTP Server Version: {version} (< 2.4.58)",
                        remediation="Upgrade Apache HTTP Server to version 2.4.58 or newer.",
                        cwe_id="CWE-400",
                        owasp_tag="A06:2021-Vulnerable and Outdated Components",
                    )
                )

    # 3. Nginx: HTTP/2 Rapid Reset & Range Filter Integer Overflow
    if "nginx" in product_str or ("nginx" in srv_name and "nginx" in version_str):
        if semver:
            # CVE-2023-44487: Rapid Reset on nginx < 1.25.3 / 1.24.1
            if (semver >= (1, 25, 0) and semver < (1, 25, 3)) or (semver >= (1, 24, 0) and semver < (1, 24, 1)):
                cve_id = "CVE-2023-44487"
                if cve_id not in cves:
                    cves.append(cve_id)
                    findings.append(
                        WebFinding(
                            category="Denial of Service - Resource Exhaustion",
                            title=f"Nginx HTTP/2 Rapid Reset DoS Vulnerability ({cve_id}) on Port {port}",
                            severity=RiskSeverity.MEDIUM,
                            endpoint=f"{target_ip}:{port}",
                            description=(
                                f"Nginx {version} is vulnerable to rapid stream cancellation over HTTP/2, "
                                "enabling distributed denial-of-service."
                            ),
                            evidence=f"Detected Nginx Version: {version}",
                            remediation="Upgrade Nginx to version 1.25.3 (mainline) or 1.24.1 (stable) or higher.",
                            cwe_id="CWE-400",
                            owasp_tag="A06:2021-Vulnerable and Outdated Components",
                        )
                    )
            # CVE-2017-7529: Range Filter Integer Overflow (Information Disclosure)
            if (0, 5, 6) <= semver <= (1, 13, 2):
                cve_id = "CVE-2017-7529"
                cves.append(cve_id)
                findings.append(
                    WebFinding(
                        category="Information Disclosure - Cache Poisoning",
                        title=f"Nginx Range Filter Integer Overflow ({cve_id}) on Port {port}",
                        severity=RiskSeverity.HIGH,
                        endpoint=f"{target_ip}:{port}",
                        description=(
                            f"Nginx {version} contains an integer overflow in the standard range filter module, "
                            "allowing attackers to leak cached files and internal server memory."
                        ),
                        evidence=f"Detected Nginx Version: {version} in vulnerable range 0.5.6 - 1.13.2",
                        remediation="Upgrade Nginx to version 1.13.3 or higher.",
                        cwe_id="CWE-190",
                        owasp_tag="A06:2021-Vulnerable and Outdated Components",
                    )
                )

    # 4. Apache Tomcat: Ghostcat (CVE-2020-1938) & PUT Method RCE (CVE-2017-12615)
    if "tomcat" in product_str or ("apache" in product_str and "tomcat" in srv_name):
        if semver:
            # Ghostcat CVE-2020-1938
            is_ghostcat = (
                (6, 0, 0) <= semver <= (6, 0, 53)
                or (7, 0, 0) <= semver < (7, 0, 100)
                or (8, 5, 0) <= semver < (8, 5, 51)
                or (9, 0, 0) <= semver < (9, 0, 31)
            )
            if is_ghostcat:
                cve_id = "CVE-2020-1938"
                cves.append(cve_id)
                findings.append(
                    WebFinding(
                        category="Network Vulnerability - Remote Code Execution",
                        title=f"Apache Tomcat Ghostcat AJP File Read/Inclusion ({cve_id}) on Port {port}",
                        severity=RiskSeverity.CRITICAL,
                        endpoint=f"{target_ip}:{port}",
                        description=(
                            f"Apache Tomcat {version} contains a default misconfiguration in the AJP protocol connector "
                            "(Ghostcat) permitting arbitrary webapp file reading and remote code execution via file upload."
                        ),
                        evidence=f"Detected Apache Tomcat Version: {version}",
                        remediation="Upgrade Apache Tomcat to 7.0.100, 8.5.51, 9.0.31 or newer and disable AJP port 8009 if unused.",
                        cwe_id="CWE-200",
                        owasp_tag="A06:2021-Vulnerable and Outdated Components",
                    )
                )

            # PUT Method RCE CVE-2017-12615
            if (7, 0, 0) <= semver <= (7, 0, 81):
                cve_id = "CVE-2017-12615"
                cves.append(cve_id)
                findings.append(
                    WebFinding(
                        category="Network Vulnerability - Remote Code Execution",
                        title=f"Apache Tomcat PUT Method JSP Upload RCE ({cve_id}) on Port {port}",
                        severity=RiskSeverity.CRITICAL,
                        endpoint=f"{target_ip}:{port}",
                        description=(
                            f"Tomcat {version} with readonly=false permits uploading arbitrary JSP files via HTTP PUT, "
                            "leading to direct remote code execution."
                        ),
                        evidence=f"Tomcat version {version} matches CVE-2017-12615 window.",
                        remediation="Upgrade Tomcat to 7.0.82 or higher and ensure readonly initialization parameter is set to true.",
                        cwe_id="CWE-434",
                        owasp_tag="A06:2021-Vulnerable and Outdated Components",
                    )
                )

    # 5. PHP: Windows CGI Argument Injection (CVE-2024-4577) & PHP 8.1.0-dev Backdoor
    if "php" in product_str or srv_name == "php":
        if "8.1.0-dev" in version_str:
            cve_id = "CVE-2021-3129"
            cves.append(cve_id)
            findings.append(
                WebFinding(
                    category="Network Vulnerability - Backdoor",
                    title=f"PHP 8.1.0-dev Zerodium Backdoor Detected on Port {port}",
                    severity=RiskSeverity.CRITICAL,
                    endpoint=f"{target_ip}:{port}",
                    description="The server runs the compromised PHP 8.1.0-dev Git commit containing an arbitrary code execution backdoor via 'User-Agentt'.",
                    evidence=f"PHP version {version} detected.",
                    remediation="Reinstall PHP from an official, verified release immediately.",
                    cwe_id="CWE-506",
                    owasp_tag="A06:2021-Vulnerable and Outdated Components",
                )
            )
        elif semver:
            # CVE-2024-4577: Windows CGI Argument Injection
            is_cve_2024_4577 = (
                ((8, 1, 0) <= semver < (8, 1, 29))
                or ((8, 2, 0) <= semver < (8, 2, 20))
                or ((8, 3, 0) <= semver < (8, 3, 8))
            )
            if is_cve_2024_4577:
                cve_id = "CVE-2024-4577"
                cves.append(cve_id)
                findings.append(
                    WebFinding(
                        category="Network Vulnerability - Remote Code Execution",
                        title=f"PHP Windows CGI Argument Injection RCE ({cve_id}) on Port {port}",
                        severity=RiskSeverity.CRITICAL,
                        endpoint=f"{target_ip}:{port}",
                        description=(
                            f"PHP {version} contains a Best-Fit character encoding conversion flaw in Windows, "
                            "allowing unauthenticated attackers to bypass escapes and execute arbitrary commands."
                        ),
                        evidence=f"PHP version {version} in vulnerable range for CVE-2024-4577.",
                        remediation="Upgrade PHP to version 8.1.29, 8.2.20, 8.3.8 or newer immediately.",
                        cwe_id="CWE-78",
                        owasp_tag="A03:2021-Injection",
                    )
                )

    # 6. OpenSSL: Heartbleed (CVE-2014-0160) & Buffer Overflow (CVE-2022-3602)
    if "openssl" in product_str or "openssl" in version_str:
        if "1.0.1" in version_str and any(version_str.endswith(f"1.0.1{x}") for x in ("a", "b", "c", "d", "e", "f", "")):
            cve_id = "CVE-2014-0160"
            cves.append(cve_id)
            findings.append(
                WebFinding(
                    category="Cryptographic Vulnerability - Memory Disclosure",
                    title=f"OpenSSL Heartbleed Memory Disclosure ({cve_id}) on Port {port}",
                    severity=RiskSeverity.CRITICAL,
                    endpoint=f"{target_ip}:{port}",
                    description="OpenSSL 1.0.1 through 1.0.1f fails to validate heartbeat packet payload lengths, allowing memory dumping of private keys and sessions.",
                    evidence=f"OpenSSL version {version} matches Heartbleed.",
                    remediation="Upgrade OpenSSL to 1.0.1g or newer and revoke/reissue all active TLS certificates.",
                    cwe_id="CWE-125",
                    owasp_tag="A02:2021-Cryptographic Failures",
                )
            )
        elif semver and (3, 0, 0) <= semver <= (3, 0, 6):
            cve_id = "CVE-2022-3602"
            cves.extend(["CVE-2022-3602", "CVE-2022-3786"])
            findings.append(
                WebFinding(
                    category="Cryptographic Vulnerability - Buffer Overflow",
                    title=f"OpenSSL 3.0 X.509 Email Address Buffer Overflow ({cve_id}) on Port {port}",
                    severity=RiskSeverity.HIGH,
                    endpoint=f"{target_ip}:{port}",
                    description=f"OpenSSL {version} contains a 4-byte buffer overflow in X.509 certificate email address verification.",
                    evidence=f"OpenSSL version {version} matches CVE-2022-3602/CVE-2022-3786.",
                    remediation="Upgrade OpenSSL to version 3.0.7 or newer.",
                    cwe_id="CWE-120",
                    owasp_tag="A06:2021-Vulnerable and Outdated Components",
                )
            )

    # 7. Microsoft IIS: HTTP.sys Remote Code Execution (CVE-2015-1635)
    if "iis" in product_str or "microsoft-iis" in product_str:
        if version_str in ("8.0", "8.5") or (semver and semver in ((8, 0, 0), (8, 5, 0))):
            cve_id = "CVE-2015-1635"
            cves.append(cve_id)
            findings.append(
                WebFinding(
                    category="Network Vulnerability - Remote Code Execution",
                    title=f"Microsoft IIS / HTTP.sys Range Header RCE ({cve_id}) on Port {port}",
                    severity=RiskSeverity.CRITICAL,
                    endpoint=f"{target_ip}:{port}",
                    description=(
                        f"Microsoft IIS {version} (HTTP.sys) contains an integer overflow in Range header parsing (MS15-034), "
                        "allowing unauthenticated remote attackers to execute arbitrary shellcode."
                    ),
                    evidence=f"Detected Microsoft-IIS Version: {version}",
                    remediation="Apply Microsoft Security Bulletin MS15-034 (KB3042553) immediately.",
                    cwe_id="CWE-190",
                    owasp_tag="A06:2021-Vulnerable and Outdated Components",
                )
            )

    # 8. Jenkins: Arbitrary File Read & CLI RCE (CVE-2024-23897)
    if "jenkins" in product_str or srv_name == "jenkins":
        if semver and semver <= (2, 441, 0):
            cve_id = "CVE-2024-23897"
            cves.append(cve_id)
            findings.append(
                WebFinding(
                    category="Network Vulnerability - Remote Code Execution",
                    title=f"Jenkins CLI Arbitrary File Read / RCE ({cve_id}) on Port {port}",
                    severity=RiskSeverity.CRITICAL,
                    endpoint=f"{target_ip}:{port}",
                    description=(
                        f"Jenkins {version} uses args4j parser in CLI commands, which expands '@' file paths by default, "
                        "allowing unauthenticated attackers to read cryptographic keys, credentials, and execute arbitrary code."
                    ),
                    evidence=f"Detected Jenkins Version: {version} (<= 2.441)",
                    remediation="Upgrade Jenkins to 2.442 or LTS 2.426.3 or newer immediately.",
                    cwe_id="CWE-22",
                    owasp_tag="A01:2021-Broken Access Control",
                )
            )

    # 9. Oracle WebLogic: Unauthenticated Administrative RCE (CVE-2020-14882)
    if "weblogic" in product_str or srv_name == "weblogic" or port in (7001, 7002):
        if any(v in version_str for v in ("10.3.6", "12.1.3", "12.2.1.3", "12.2.1.4", "14.1.1.0")):
            cve_id = "CVE-2020-14882"
            cves.append(cve_id)
            findings.append(
                WebFinding(
                    category="Network Vulnerability - Remote Code Execution",
                    title=f"Oracle WebLogic Server Console Auth Bypass RCE ({cve_id}) on Port {port}",
                    severity=RiskSeverity.CRITICAL,
                    endpoint=f"{target_ip}:{port}",
                    description=(
                        f"Oracle WebLogic Server {version} allows unauthenticated remote attackers to bypass admin console authentication "
                        "via double URL-encoding and execute arbitrary operating system commands."
                    ),
                    evidence=f"Detected WebLogic Version: {version}",
                    remediation="Apply Oracle Critical Patch Update (CPU) for CVE-2020-14882 immediately.",
                    cwe_id="CWE-287",
                    owasp_tag="A07:2021-Identification and Authentication Failures",
                )
            )

    # 10. F5 BIG-IP: iControl REST Auth Bypass RCE (CVE-2022-1388)
    if "big-ip" in product_str or "f5" in product_str:
        cve_id = "CVE-2022-1388"
        cves.append(cve_id)
        findings.append(
            WebFinding(
                category="Network Vulnerability - Remote Code Execution",
                title=f"F5 BIG-IP iControl REST Authentication Bypass RCE ({cve_id}) on Port {port}",
                severity=RiskSeverity.CRITICAL,
                endpoint=f"{target_ip}:{port}",
                description="F5 BIG-IP iControl REST interface permits authentication bypass via Connection header manipulation, enabling root command execution.",
                evidence=f"Detected F5 BIG-IP endpoint on port {port}.",
                remediation="Upgrade BIG-IP software or block external management access to the iControl REST interface.",
                cwe_id="CWE-306",
                owasp_tag="A07:2021-Identification and Authentication Failures",
            )
        )

    # 11. Redis: Unauthenticated Public Datastore (CWE-306)
    if srv_name == "redis" or port == 6379:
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

    # 12. PostgreSQL / MySQL / MongoDB / Elasticsearch / Docker / Kubelet Exposures
    if srv_name in ("mongodb", "mongo") or port == 27017:
        if meta.get("unauthenticated_access") is True or meta.get("auth_required") is False:
            cves.append("CWE-306")
            findings.append(
                WebFinding(
                    category="Security Misconfiguration - Unauthenticated Database",
                    title=f"Unauthenticated MongoDB Instance Exposed on Port {port}",
                    severity=RiskSeverity.CRITICAL,
                    endpoint=f"{target_ip}:{port}",
                    description="MongoDB allows unauthenticated remote client connections without password enforcement (NoSQL data exposure).",
                    evidence=f"Connected to MongoDB on {target_ip}:{port} without credentials.",
                    remediation="Enable authorization in mongod.conf ('security.authorization: enabled').",
                    cwe_id="CWE-306",
                    owasp_tag="A01:2021-Broken Access Control",
                )
            )

    if srv_name == "docker" or port in (2375, 2376):
        if meta.get("unauthenticated_access") is True or port == 2375:
            cves.append("CWE-306")
            findings.append(
                WebFinding(
                    category="Security Misconfiguration - Exposed Container Engine",
                    title=f"Unprotected Docker Engine TCP Socket Exposed on Port {port}",
                    severity=RiskSeverity.CRITICAL,
                    endpoint=f"{target_ip}:{port}",
                    description="Docker daemon is exposed over TCP without mutual TLS authentication, allowing remote root host takeover via container escape.",
                    evidence=f"Docker API accessible without TLS on {target_ip}:{port}",
                    remediation="Disable TCP socket exposure or enforce mTLS certificate authentication for Docker daemon.",
                    cwe_id="CWE-306",
                    owasp_tag="A05:2021-Security Misconfiguration",
                )
            )

    # 13. SMBv1 Protocol Enabled: EternalBlue Risk (MS17-010 / CVE-2017-0144)
    if srv_name in ("smb", "microsoft-ds") or port in (445, 139):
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

    # 14. RDP Without NLA (Network Level Authentication) - BlueKeep Risk (CVE-2019-0708)
    if srv_name == "rdp" or port == 3389:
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

    # 15. vsftpd 2.3.4 Backdoor (CVE-2011-2523)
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

    # 16. ProFTPD 1.3.5 mod_copy Arbitrary File Copy (CVE-2015-3306)
    if "proftpd" in product_str and "1.3.5" in version_str:
        cve_id = "CVE-2015-3306"
        cves.append(cve_id)
        findings.append(
            WebFinding(
                category="Network Vulnerability - Arbitrary File Copy",
                title=f"ProFTPD 1.3.5 mod_copy Arbitrary File Execution ({cve_id}) on Port {port}",
                severity=RiskSeverity.HIGH,
                endpoint=f"{target_ip}:{port}",
                description="ProFTPD 1.3.5 with mod_copy allows unauthenticated attackers to copy arbitrary files to web roots using CPFR/CPTO commands.",
                evidence=f"ProFTPD version {version} matches CVE-2015-3306.",
                remediation="Upgrade ProFTPD to 1.3.6 or newer, or disable mod_copy.",
                cwe_id="CWE-284",
                owasp_tag="A06:2021-Vulnerable and Outdated Components",
            )
        )

    return cves, findings
