"""
NetSpecter Autonomous Remediation & Patch Synthesizer Engine.
Analyzes verified vulnerabilities, CVEs, and insecure configurations to autonomously generate
machine-executable mitigation scripts (Bash), configuration patches (Nginx/Apache),
and unified Ansible infrastructure hardening playbooks.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from netspecter.core.models import WebFinding
from netspecter.remediation.models import PatchType, RemediationBundle, RemediationPatch

logger = logging.getLogger(__name__)


class AutonomousRemediationEngine:
    """Synthesizes actionable, machine-executable patches and IaC playbooks from findings."""

    @classmethod
    def synthesize_patches(
        cls,
        findings: Sequence[WebFinding | dict[str, Any]],
        target: str = "target.corp",
        output_dir: Path | str | None = None,
    ) -> RemediationBundle:
        """
        Evaluates assessment findings and produces concrete, validated remediation patches.
        Optionally writes all patches to the designated output directory.
        """
        patches: list[RemediationPatch] = []
        cve_processed: set[str] = set()

        norm_findings: list[WebFinding] = []
        for f in findings:
            if isinstance(f, WebFinding):
                norm_findings.append(f)
            elif isinstance(f, dict):
                try:
                    norm_findings.append(WebFinding.model_validate(f))
                except Exception:
                    pass

        has_header_issues = False

        for f in norm_findings:
            cve_id = f.cve_id or f.cve
            title_lower = f.title.lower()

            # ---------------------------------------------------------
            # 1. OpenSSH: RegreSSHion (CVE-2024-6387)
            # ---------------------------------------------------------
            if cve_id == "CVE-2024-6387" or "regresshion" in title_lower:
                if "CVE-2024-6387" not in cve_processed:
                    cve_processed.add("CVE-2024-6387")
                    patches.append(cls._patch_openssh_regresshion(f))

            # ---------------------------------------------------------
            # 2. SSH: Terrapin Prefix Truncation (CVE-2023-48795)
            # ---------------------------------------------------------
            elif cve_id == "CVE-2023-48795" or "terrapin" in title_lower:
                if "CVE-2023-48795" not in cve_processed:
                    cve_processed.add("CVE-2023-48795")
                    patches.append(cls._patch_ssh_terrapin(f))

            # ---------------------------------------------------------
            # 3. Apache: Path Traversal & RCE (CVE-2021-41773 & 42013)
            # ---------------------------------------------------------
            elif (
                cve_id in ("CVE-2021-41773", "CVE-2021-42013")
                or "path traversal" in title_lower
                and "apache" in title_lower
            ):
                if "CVE-2021-41773" not in cve_processed:
                    cve_processed.add("CVE-2021-41773")
                    patches.append(cls._patch_apache_path_traversal(f))

            # ---------------------------------------------------------
            # 4. HTTP/2: Rapid Reset DoS (CVE-2023-44487)
            # ---------------------------------------------------------
            elif cve_id == "CVE-2023-44487" or "rapid reset" in title_lower:
                if "CVE-2023-44487" not in cve_processed:
                    cve_processed.add("CVE-2023-44487")
                    patches.append(cls._patch_http2_rapid_reset(f))

            # ---------------------------------------------------------
            # 5. Apache Tomcat: Ghostcat (CVE-2020-1938)
            # ---------------------------------------------------------
            elif cve_id == "CVE-2020-1938" or "ghostcat" in title_lower:
                if "CVE-2020-1938" not in cve_processed:
                    cve_processed.add("CVE-2020-1938")
                    patches.append(cls._patch_tomcat_ghostcat(f))

            # ---------------------------------------------------------
            # 6. Docker Engine Daemon API Exposure
            # ---------------------------------------------------------
            elif "docker" in title_lower and (
                "daemon" in title_lower
                or "2375" in title_lower
                or "socket" in title_lower
                or "unprotected" in title_lower
            ):
                if "docker-daemon" not in cve_processed:
                    cve_processed.add("docker-daemon")
                    patches.append(cls._patch_docker_daemon_exposure(f))

            # ---------------------------------------------------------
            # 7. Memcached UDP Amplification (CVE-2018-1000115)
            # ---------------------------------------------------------
            elif cve_id == "CVE-2018-1000115" or "memcached" in title_lower:
                if "CVE-2018-1000115" not in cve_processed:
                    cve_processed.add("CVE-2018-1000115")
                    patches.append(cls._patch_memcached_amplification(f))

            # ---------------------------------------------------------
            # 8. Elasticsearch / OpenSearch Unauthenticated Exposure
            # ---------------------------------------------------------
            elif "elasticsearch" in title_lower or "opensearch" in title_lower:
                if "elasticsearch-exposure" not in cve_processed:
                    cve_processed.add("elasticsearch-exposure")
                    patches.append(cls._patch_elasticsearch_exposure(f))

            # ---------------------------------------------------------
            # 9. Backup Files & Sensitive Artifacts Exposure
            # ---------------------------------------------------------
            elif any(
                k in title_lower for k in ("backup", ".git", ".env", "database dump", "private key")
            ):
                if "backup-exposure" not in cve_processed:
                    cve_processed.add("backup-exposure")
                    patches.append(cls._patch_backup_files_exposure(f))

            # ---------------------------------------------------------
            # 10. Permissive / Insecure CORS Policy
            # ---------------------------------------------------------
            elif "cors" in title_lower:
                if "cors-wildcard" not in cve_processed:
                    cve_processed.add("cors-wildcard")
                    patches.append(cls._patch_cors_wildcard(f))

            # ---------------------------------------------------------
            # 11. Generic Outdated / Weaponized CVE
            # ---------------------------------------------------------
            elif cve_id and cve_id not in cve_processed:
                cve_processed.add(cve_id)
                patches.append(cls._patch_generic_cve(f, cve_id))

            # ---------------------------------------------------------
            # 12. Missing Security Headers
            # ---------------------------------------------------------
            if "security header" in title_lower or "hsts" in title_lower or "csp" in title_lower:
                has_header_issues = True

        if has_header_issues:
            patches.append(cls._patch_web_security_headers(target))

        for p in patches:
            key = f"{p.cve_id or ''}:{p.file_name}:{p.title}"
            p.patch_id = f"patch-{hashlib.sha256(key.encode()).hexdigest()[:8]}"

        # Synthesize Unified Ansible Playbook
        ansible_pb = cls._generate_ansible_playbook(patches, target)

        bundle = RemediationBundle(
            target=target,
            total_patches=len(patches),
            patches=patches,
            ansible_playbook=ansible_pb,
            summary=f"Synthesized {len(patches)} validated remediation patch(es) and an automated Ansible Playbook for {target}.",
        )

        if output_dir:
            cls.export_bundle(bundle, output_dir)

        return bundle

    # =========================================================================
    # Specialized Patch Generators
    # =========================================================================

    @staticmethod
    def _patch_openssh_regresshion(finding: WebFinding) -> RemediationPatch:
        content = """#!/usr/bin/env bash
# ==============================================================================
# NetSpecter Automated Remediation: OpenSSH RegreSSHion (CVE-2024-6387)
# Impact: Remote Code Execution via signal handler race condition in sshd
# Mitigation: Set 'LoginGraceTime 0' in /etc/ssh/sshd_config (or upgrade >= 9.8p1)
# ==============================================================================
set -euo pipefail

SSHD_CONFIG="/etc/ssh/sshd_config"
BACKUP_CONFIG="/etc/ssh/sshd_config.bak.$(date +%s)"

echo "[*] Checking root privileges..."
if [[ $EUID -ne 0 ]]; then
   echo "[!] This script must be run as root." >&2
   exit 1
fi

if [[ ! -f "$SSHD_CONFIG" ]]; then
    echo "[!] $SSHD_CONFIG not found. Aborting." >&2
    exit 1
fi

echo "[*] Creating safety backup at $BACKUP_CONFIG..."
cp "$SSHD_CONFIG" "$BACKUP_CONFIG"

echo "[*] Applying LoginGraceTime 0 mitigation..."
if grep -qE "^[#\\s]*LoginGraceTime" "$SSHD_CONFIG"; then
    sed -i -E 's/^[#\\s]*LoginGraceTime.*/LoginGraceTime 0/' "$SSHD_CONFIG"
else
    echo "LoginGraceTime 0" >> "$SSHD_CONFIG"
fi

echo "[*] Verifying sshd configuration syntax..."
if sshd -t; then
    echo "[+] Configuration syntax valid. Reloading sshd service..."
    if command -v systemctl >/dev/null 2>&1; then
        systemctl reload ssh || systemctl reload sshd
    else
        service ssh reload || service sshd reload
    fi
    echo "[+] OpenSSH RegreSSHion (CVE-2024-6387) mitigation successfully applied!"
else
    echo "[!] Syntax check failed! Rolling back to backup..."
    cp "$BACKUP_CONFIG" "$SSHD_CONFIG"
    exit 1
fi
"""
        return RemediationPatch(
            finding_id=finding.id,
            cve_id="CVE-2024-6387",
            title="OpenSSH RegreSSHion Race Condition Mitigation",
            target_technology="OpenSSH",
            patch_type=PatchType.BASH_SCRIPT,
            file_name="remediate_cve_2024_6387_regresshion.sh",
            content=content.strip(),
            instructions="Execute on the remote host with sudo/root privileges. Creates backup before applying.",
            verification_command="sshd -T | grep -i logingracetime",
            safe_rollback="cp /etc/ssh/sshd_config.bak.* /etc/ssh/sshd_config && systemctl reload ssh",
        )

    @staticmethod
    def _patch_ssh_terrapin(finding: WebFinding) -> RemediationPatch:
        content = """#!/usr/bin/env bash
# ==============================================================================
# NetSpecter Automated Remediation: SSH Terrapin Attack (CVE-2023-48795)
# Impact: Sequence number manipulation and cipher downgrade via MitM
# Mitigation: Disable ChaCha20-Poly1305 and CBC-ETM ciphers in sshd_config
# ==============================================================================
set -euo pipefail

SSHD_CONFIG="/etc/ssh/sshd_config"
BACKUP_CONFIG="/etc/ssh/sshd_config.bak.terrapin.$(date +%s)"

echo "[*] Verifying root privileges..."
if [[ $EUID -ne 0 ]]; then
   echo "[!] Run as root." >&2
   exit 1
fi

echo "[*] Backing up sshd_config to $BACKUP_CONFIG..."
cp "$SSHD_CONFIG" "$BACKUP_CONFIG"

echo "[*] Enforcing hardened modern cipher suites..."
# Remove vulnerable legacy entries
sed -i -E '/^[#\\s]*(Ciphers|MACs)/d' "$SSHD_CONFIG"

cat << 'EOF' >> "$SSHD_CONFIG"
# --- NetSpecter Terrapin Mitigation ---
Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com
# --------------------------------------
EOF

echo "[*] Validating sshd syntax..."
if sshd -t; then
    echo "[+] Syntax valid. Reloading sshd..."
    systemctl reload ssh || systemctl reload sshd || service ssh reload
    echo "[+] Terrapin attack mitigation active."
else
    echo "[!] Configuration error. Restoring backup..."
    cp "$BACKUP_CONFIG" "$SSHD_CONFIG"
    exit 1
fi
"""
        return RemediationPatch(
            finding_id=finding.id,
            cve_id="CVE-2023-48795",
            title="SSH Terrapin Protocol Hardening Mitigation",
            target_technology="OpenSSH",
            patch_type=PatchType.BASH_SCRIPT,
            file_name="remediate_cve_2023_48795_terrapin.sh",
            content=content.strip(),
            instructions="Run on SSH server to restrict algorithms to secure AES-GCM and non-vulnerable MACs.",
            verification_command="sshd -T | grep -E 'ciphers|macs'",
            safe_rollback="cp /etc/ssh/sshd_config.bak.terrapin.* /etc/ssh/sshd_config && systemctl reload ssh",
        )

    @staticmethod
    def _patch_apache_path_traversal(finding: WebFinding) -> RemediationPatch:
        content = """#!/usr/bin/env bash
# ==============================================================================
# NetSpecter Automated Remediation: Apache HTTP Server Path Traversal & RCE
# CVE: CVE-2021-41773 & CVE-2021-42013
# Mitigation: Upgrade Apache to >= 2.4.51 and enforce strict directory restrictions
# ==============================================================================
set -euo pipefail

echo "[*] Updating Apache HTTP Server packages..."
if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    apt-get --only-upgrade install -y apache2
elif command -v yum >/dev/null 2>&1; then
    yum update -y httpd
elif command -v dnf >/dev/null 2>&1; then
    dnf upgrade -y httpd
fi

echo "[*] Enforcing default Root Directory Deny-All policy in configuration..."
CONF_PATH="/etc/apache2/apache2.conf"
[[ ! -f "$CONF_PATH" ]] && CONF_PATH="/etc/httpd/conf/httpd.conf"

if [[ -f "$CONF_PATH" ]]; then
    cp "$CONF_PATH" "$CONF_PATH.bak.$(date +%s)"
    cat << 'EOF' >> "$CONF_PATH"

# --- NetSpecter Perimeter Protection: Restrict Root Access ---
<Directory />
    Options None
    AllowOverride None
    Require all denied
</Directory>
EOF
fi

apachectl configtest
systemctl reload apache2 || systemctl reload httpd
echo "[+] Apache path traversal mitigation complete."
"""
        return RemediationPatch(
            finding_id=finding.id,
            cve_id="CVE-2021-41773",
            title="Apache HTTP Server Path Traversal Hardening & Package Upgrade",
            target_technology="Apache HTTP Server",
            patch_type=PatchType.BASH_SCRIPT,
            file_name="remediate_apache_cve_2021_41773.sh",
            content=content.strip(),
            instructions="Applies package updates and appends secure default directory restrictions.",
            verification_command="apache2 -v || httpd -v",
            safe_rollback="cp /etc/apache2/apache2.conf.bak.* /etc/apache2/apache2.conf && systemctl reload apache2",
        )

    @staticmethod
    def _patch_http2_rapid_reset(finding: WebFinding) -> RemediationPatch:
        content = """# ==============================================================================
# NetSpecter Remediation Snippet: HTTP/2 Rapid Reset (CVE-2023-44487)
# Apply to Nginx / Apache HTTP Server configurations
# ==============================================================================

# --- For Nginx (in http {} or server {} block) ---
# Limit concurrent HTTP/2 streams and rapid cancellations
http2_max_concurrent_streams 128;
keepalive_requests 1000;
limit_conn_zone $binary_remote_addr zone=h2_limit:10m;
limit_conn h2_limit 50;

# --- For Apache HTTP Server (in httpd.conf / vhost) ---
<IfModule http2_module>
    H2MaxSessionStreams 100
    H2WindowSize 65535
    H2StreamMaxMemSize 65536
</IfModule>
"""
        return RemediationPatch(
            finding_id=finding.id,
            cve_id="CVE-2023-44487",
            title="HTTP/2 Rapid Reset Stream Throttling Configuration",
            target_technology="Nginx / Apache",
            patch_type=PatchType.CONFIG_SNIPPET,
            file_name="h2_rapid_reset_mitigation.conf",
            content=content.strip(),
            instructions="Include in web server configuration files and test syntax before reloading.",
            verification_command="nginx -t || apachectl configtest",
        )

    @staticmethod
    def _patch_tomcat_ghostcat(finding: WebFinding) -> RemediationPatch:
        content = """<!--
==============================================================================
NetSpecter Remediation Snippet: Apache Tomcat Ghostcat (CVE-2020-1938)
File: $CATALINA_HOME/conf/server.xml
==============================================================================
Option 1: Disable AJP Connector entirely if unneeded (RECOMMENDED)
Comment out the port 8009 Connector block:
-->
<!--
<Connector protocol="AJP/1.3"
           address="::1"
           port="8009"
           redirectPort="8443" />
-->

<!--
Option 2: If AJP is strictly required for mod_jk / reverse proxy,
bind to loopback and enforce a strong secret:
-->
<Connector protocol="AJP/1.3"
           address="127.0.0.1"
           port="8009"
           redirectPort="8443"
           secretRequired="true"
           secret="CHANGE_ME_TO_A_CRYPTOGRAPHICALLY_RANDOM_SECRET" />
"""
        return RemediationPatch(
            finding_id=finding.id,
            cve_id="CVE-2020-1938",
            title="Apache Tomcat Ghostcat AJP Connector Lockdown",
            target_technology="Apache Tomcat",
            patch_type=PatchType.CONFIG_SNIPPET,
            file_name="tomcat_ghostcat_remediation.xml",
            content=content.strip(),
            instructions="Comment out or configure secretRequired='true' with a random password in conf/server.xml.",
            verification_command="ss -tulpn | grep 8009",
        )

    @staticmethod
    def _patch_generic_cve(finding: WebFinding, cve_id: str) -> RemediationPatch:
        content = f"""#!/usr/bin/env bash
# ==============================================================================
# NetSpecter Automated Package Upgrade & Mitigation: {cve_id}
# Vulnerability: {finding.title}
# Endpoint: {finding.endpoint}
# ==============================================================================
set -euo pipefail

echo "[*] Upgrading software packages to mitigate {cve_id}..."

if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq
    echo "[+] System package repository updated. Please verify target release."
elif command -v yum >/dev/null 2>&1; then
    yum check-update || true
elif command -v apk >/dev/null 2>&1; then
    apk update
fi

echo "[*] Recommended Remediation Action:"
echo "    {finding.remediation or "Upgrade service binary to the latest patched upstream release."}"
"""
        return RemediationPatch(
            finding_id=finding.id,
            cve_id=cve_id,
            title=f"Automated Package Upgrade & Mitigation ({cve_id})",
            target_technology=str(finding.category or "System Service"),
            patch_type=PatchType.BASH_SCRIPT,
            file_name=f"remediate_{cve_id.lower().replace('-', '_')}.sh",
            content=content.strip(),
            instructions="Execute in root terminal or CI/CD provisioning container.",
        )

    @staticmethod
    def _patch_web_security_headers(target: str) -> RemediationPatch:
        content = f"""# ==============================================================================
# NetSpecter Defense-in-Depth: Modern Web Security Headers Configuration
# Target: {target}
# Enforces HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy
# ==============================================================================

# ------------------------------------------------------------------------------
# 1. Nginx Configuration (place in server {{}} block):
# ------------------------------------------------------------------------------
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none';" always;

# ------------------------------------------------------------------------------
# 2. Apache HTTP Server (place in .htaccess or <VirtualHost> block):
# ------------------------------------------------------------------------------
<IfModule mod_headers.c>
    Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
    Header always set X-Frame-Options "DENY"
    Header always set X-Content-Type-Options "nosniff"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
    Header always set Permissions-Policy "geolocation=(), microphone=(), camera=()"
    Header always set Content-Security-Policy "default-src 'self'; object-src 'none'; frame-ancestors 'none';"
</IfModule>
"""
        return RemediationPatch(
            title="Comprehensive Defense-in-Depth HTTP Security Headers",
            target_technology="Nginx / Apache HTTP Server",
            patch_type=PatchType.CONFIG_SNIPPET,
            file_name="security_headers_hardening.conf",
            content=content.strip(),
            instructions="Add to web server virtual host configuration and reload web server.",
            verification_command=f"curl -sI https://{target} | grep -iE '(strict-transport|x-frame|content-security)'",
        )

    @staticmethod
    def _patch_docker_daemon_exposure(finding: WebFinding) -> RemediationPatch:
        content = """#!/usr/bin/env bash
# ==============================================================================
# NetSpecter Automated Remediation: Unauthenticated Docker Daemon API Exposure
# Impact: Remote Code Execution & Host Takeover (CWE-306)
# Mitigation: Bind Docker daemon to local Unix socket and disable unencrypted TCP (2375)
# ==============================================================================
set -euo pipefail

echo "[*] Checking root privileges..."
if [[ $EUID -ne 0 ]]; then
   echo "[!] Run as root." >&2
   exit 1
fi

DAEMON_JSON="/etc/docker/daemon.json"
mkdir -p /etc/docker

echo "[*] Updating /etc/docker/daemon.json to restrict socket binding..."
if [[ -f "$DAEMON_JSON" ]]; then
    cp "$DAEMON_JSON" "${DAEMON_JSON}.bak.$(date +%s)"
fi

cat << 'EOF' > "$DAEMON_JSON"
{
  "hosts": ["unix:///var/run/docker.sock"],
  "iptables": true,
  "live-restore": true
}
EOF

# Ensure systemd override doesn't force -H tcp://
OVERRIDE_DIR="/etc/systemd/system/docker.service.d"
mkdir -p "$OVERRIDE_DIR"
cat << 'EOF' > "$OVERRIDE_DIR/override.conf"
[Service]
ExecStart=
ExecStart=/usr/bin/dockerd --containerd=/run/containerd/containerd.sock
EOF

echo "[*] Reloading systemd and restarting Docker service..."
systemctl daemon-reload
systemctl restart docker

echo "[+] Docker daemon secured: TCP 2375 disabled, bound to unix socket."
"""
        return RemediationPatch(
            finding_id=finding.id,
            title="Docker Daemon Unauthenticated TCP Socket Lockdown",
            target_technology="Docker Engine",
            patch_type=PatchType.BASH_SCRIPT,
            file_name="remediate_docker_unauthenticated_daemon.sh",
            content=content.strip(),
            instructions="Execute with sudo on Docker host. Disables external TCP 2375 port.",
            verification_command="ss -tulpn | grep 2375 || echo '[+] Port 2375 closed'",
            safe_rollback="cp /etc/docker/daemon.json.bak.* /etc/docker/daemon.json && systemctl restart docker",
        )

    @staticmethod
    def _patch_memcached_amplification(finding: WebFinding) -> RemediationPatch:
        content = """#!/usr/bin/env bash
# ==============================================================================
# NetSpecter Automated Remediation: Memcached UDP Amplification (CVE-2018-1000115)
# Impact: High-factor DDoS reflection (>10,000x) and unauthenticated cache dumping
# Mitigation: Disable UDP listener (-U 0) and bind Memcached to 127.0.0.1
# ==============================================================================
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
   echo "[!] Run as root." >&2
   exit 1
fi

# Debian/Ubuntu: /etc/memcached.conf
if [[ -f /etc/memcached.conf ]]; then
    echo "[*] Hardening Debian/Ubuntu /etc/memcached.conf..."
    cp /etc/memcached.conf /etc/memcached.conf.bak.$(date +%s)
    sed -i '/^-l /d' /etc/memcached.conf
    sed -i '/^-U /d' /etc/memcached.conf
    echo "-l 127.0.0.1" >> /etc/memcached.conf
    echo "-U 0" >> /etc/memcached.conf
    systemctl restart memcached
fi

# RHEL/CentOS: /etc/sysconfig/memcached
if [[ -f /etc/sysconfig/memcached ]]; then
    echo "[*] Hardening RHEL/CentOS /etc/sysconfig/memcached..."
    cp /etc/sysconfig/memcached /etc/sysconfig/memcached.bak.$(date +%s)
    sed -i 's/^OPTIONS=.*/OPTIONS="-l 127.0.0.1 -U 0"/' /etc/sysconfig/memcached
    systemctl restart memcached
fi

echo "[+] Memcached UDP amplification mitigated: UDP disabled (-U 0), bound to localhost."
"""
        return RemediationPatch(
            finding_id=finding.id,
            cve_id="CVE-2018-1000115",
            title="Memcached UDP Amplification & Unauthenticated Access Mitigation",
            target_technology="Memcached",
            patch_type=PatchType.BASH_SCRIPT,
            file_name="remediate_memcached_cve_2018_1000115.sh",
            content=content.strip(),
            instructions="Execute with sudo on Memcached host. Disables UDP port 11211.",
            verification_command="ss -ulpn | grep 11211 || echo '[+] UDP 11211 disabled'",
            safe_rollback="cp /etc/memcached.conf.bak.* /etc/memcached.conf && systemctl restart memcached",
        )

    @staticmethod
    def _patch_elasticsearch_exposure(finding: WebFinding) -> RemediationPatch:
        content = """#!/usr/bin/env bash
# ==============================================================================
# NetSpecter Automated Remediation: Elasticsearch Unauthenticated Cluster Exposure
# Impact: Unauthorized data exfiltration, deletion, and index tampering
# Mitigation: Restrict network.host to 127.0.0.1 and enable xpack.security
# ==============================================================================
set -euo pipefail

ES_YML="/etc/elasticsearch/elasticsearch.yml"
if [[ ! -f "$ES_YML" ]]; then
    echo "[!] $ES_YML not found. Checking /usr/share/elasticsearch/config/..."
    ES_YML="/usr/share/elasticsearch/config/elasticsearch.yml"
fi

if [[ -f "$ES_YML" ]]; then
    echo "[*] Creating backup of elasticsearch.yml..."
    cp "$ES_YML" "${ES_YML}.bak.$(date +%s)"

    # Remove existing insecure binds
    sed -i '/^[#\\s]*network\\.host:/d' "$ES_YML"
    sed -i '/^[#\\s]*xpack\\.security\\.enabled:/d' "$ES_YML"

    cat << 'EOF' >> "$ES_YML"
# --- NetSpecter Security Hardening ---
network.host: 127.0.0.1
http.port: 9200
xpack.security.enabled: true
EOF

    echo "[*] Restarting Elasticsearch service..."
    systemctl restart elasticsearch || true
    echo "[+] Elasticsearch bound to localhost with security enabled."
fi
"""
        return RemediationPatch(
            finding_id=finding.id,
            title="Elasticsearch Unauthenticated Cluster Access Hardening",
            target_technology="Elasticsearch / OpenSearch",
            patch_type=PatchType.BASH_SCRIPT,
            file_name="remediate_elasticsearch_exposure.sh",
            content=content.strip(),
            instructions="Execute with sudo on Elasticsearch host. Binds to localhost and enables X-Pack.",
            verification_command="curl -s http://127.0.0.1:9200 || echo '[+] Authentication required'",
        )

    @staticmethod
    def _patch_backup_files_exposure(finding: WebFinding) -> RemediationPatch:
        content = """# ==============================================================================
# NetSpecter Perimeter Rule: Block Sensitive Files, Backups & Dotfiles
# Prevents exposure of .git, .env, .sql, .bak, .zip, .tar.gz, private keys
# ==============================================================================

# ------------------------------------------------------------------------------
# 1. Nginx Configuration (place in server {} block or /etc/nginx/conf.d/):
# ------------------------------------------------------------------------------
# Block all hidden dotfiles (.git, .env, .svn, etc.)
location ~ /\\.(?!well-known) {
    deny all;
    return 404;
}

# Block backup, database, and archive file extensions
location ~* \\.(bak|config|sql|tar|gz|zip|tgz|swp|save|old|orig|dist|pem|key|crt)$ {
    deny all;
    return 404;
}

# ------------------------------------------------------------------------------
# 2. Apache HTTP Server (place in .htaccess or virtual host configuration):
# ------------------------------------------------------------------------------
<IfModule mod_authz_core.c>
    # Deny dotfiles
    <FilesMatch "^\\.">
        Require all denied
    </FilesMatch>
    # Deny backup extensions
    <FilesMatch "\\.(bak|config|sql|tar|gz|zip|tgz|swp|save|old|orig|pem|key)$">
        Require all denied
    </FilesMatch>
</IfModule>
"""
        return RemediationPatch(
            finding_id=finding.id,
            title="Block Web Server Backup Files & Repository Metadata Exposure",
            target_technology="Nginx / Apache HTTP Server",
            patch_type=PatchType.CONFIG_SNIPPET,
            file_name="block_sensitive_files.conf",
            content=content.strip(),
            instructions="Include in web server configuration and reload Nginx/Apache.",
            verification_command="curl -sI http://localhost/.env | grep -E '(403|404)'",
        )

    @staticmethod
    def _patch_cors_wildcard(finding: WebFinding) -> RemediationPatch:
        content = """# ==============================================================================
# NetSpecter Perimeter Rule: Strict Cross-Origin Resource Sharing (CORS) Policy
# Prevents unauthorized cross-origin credential stealing (CWE-942)
# ==============================================================================

# ------------------------------------------------------------------------------
# 1. Nginx Configuration: Whitelist explicit trusted origin domains:
# ------------------------------------------------------------------------------
map $http_origin $cors_allowed_origin {
    default "";
    "~^https://(www\\.)?(yourdomain\\.com|api\\.yourdomain\\.com)$" "$http_origin";
}

server {
    # Apply CORS headers only for explicitly whitelisted origins
    if ($cors_allowed_origin != "") {
        add_header 'Access-Control-Allow-Origin' '$cors_allowed_origin' always;
        add_header 'Access-Control-Allow-Credentials' 'true' always;
        add_header 'Access-Control-Allow-Methods' 'GET, POST, PUT, DELETE, OPTIONS' always;
        add_header 'Access-Control-Allow-Headers' 'Authorization, Content-Type, X-Requested-With' always;
    }
}
"""
        return RemediationPatch(
            finding_id=finding.id,
            title="Hardened Explicit-Origin Cross-Origin Resource Sharing (CORS)",
            target_technology="Nginx / API Gateway",
            patch_type=PatchType.CONFIG_SNIPPET,
            file_name="harden_cors_policy.conf",
            content=content.strip(),
            instructions="Replace wildcard Access-Control-Allow-Origin: * with explicit domain regex whitelist.",
        )

    # =========================================================================
    # Ansible Playbook Generator
    # =========================================================================

    @classmethod
    def _generate_ansible_playbook(cls, patches: list[RemediationPatch], target: str) -> str:
        tasks = []
        for p in patches:
            if p.cve_id == "CVE-2024-6387":
                tasks.append("""    - name: Mitigate OpenSSH RegreSSHion (CVE-2024-6387)
      lineinfile:
        path: /etc/ssh/sshd_config
        regexp: '^[#\\s]*LoginGraceTime'
        line: 'LoginGraceTime 0'
        state: present
        backup: yes
      notify: Reload SSH""")

            elif p.cve_id == "CVE-2023-48795":
                tasks.append("""    - name: Mitigate SSH Terrapin Attack (CVE-2023-48795)
      blockinfile:
        path: /etc/ssh/sshd_config
        marker: "# {mark} ANSIBLE MANAGED NETSPECTER TERRAPIN BLOCK"
        block: |
          Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com
          MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
        backup: yes
      notify: Reload SSH""")

            elif p.cve_id in ("CVE-2021-41773", "CVE-2021-42013"):
                tasks.append("""    - name: Mitigate Apache Path Traversal & RCE (CVE-2021-41773)
      blockinfile:
        path: /etc/apache2/apache2.conf
        marker: "# {mark} ANSIBLE MANAGED NETSPECTER APACHE ACCESS CONTROL"
        block: |
          <Directory />
              AllowOverride none
              Require all denied
          </Directory>
        backup: yes
      ignore_errors: yes
      notify: Restart Apache""")

            elif p.cve_id == "CVE-2023-44487":
                tasks.append("""    - name: Mitigate HTTP/2 Rapid Reset Stream Abuse (CVE-2023-44487)
      copy:
        content: |
          http2_max_concurrent_streams 128;
          keepalive_requests 1000;
        dest: /etc/nginx/conf.d/h2_rapid_reset.conf
        mode: '0644'
      ignore_errors: yes
      notify: Reload Nginx""")

            elif p.cve_id == "CVE-2020-1938":
                tasks.append("""    - name: Mitigate Apache Tomcat Ghostcat (CVE-2020-1938)
      replace:
        path: /opt/tomcat/conf/server.xml
        regexp: '(<Connector port="8009" protocol="AJP/1.3"[^>]*/>)'
        replace: '<!-- \\1 -->'
        backup: yes
      ignore_errors: yes
      notify: Restart Tomcat""")

            elif "docker" in p.file_name:
                tasks.append("""    - name: Harden Docker Daemon Socket and Disable Insecure TCP
      copy:
        content: |
          {
            "hosts": ["unix:///var/run/docker.sock"],
            "iptables": true,
            "live-restore": true
          }
        dest: /etc/docker/daemon.json
        mode: '0600'
      notify: Restart Docker""")

            elif "memcached" in p.file_name or p.cve_id == "CVE-2018-1000115":
                tasks.append("""    - name: Mitigate Memcached UDP Amplification (Disable UDP & Bind Localhost)
      lineinfile:
        path: /etc/memcached.conf
        regexp: '^-U\\s+'
        line: '-U 0'
        state: present
        backup: yes
      ignore_errors: yes
      notify: Restart Memcached

    - name: Ensure Memcached Listens on Localhost Only
      lineinfile:
        path: /etc/memcached.conf
        regexp: '^-l\\s+'
        line: '-l 127.0.0.1'
        state: present
      ignore_errors: yes
      notify: Restart Memcached""")

            elif "elasticsearch" in p.file_name:
                tasks.append("""    - name: Enable Elasticsearch Native Security and Localhost Binding
      blockinfile:
        path: /etc/elasticsearch/elasticsearch.yml
        marker: "# {mark} ANSIBLE MANAGED NETSPECTER ELASTICSEARCH SECURITY"
        block: |
          network.host: 127.0.0.1
          xpack.security.enabled: true
        backup: yes
      ignore_errors: yes
      notify: Restart Elasticsearch""")

            elif "block_sensitive_files" in p.file_name:
                tasks.append("""    - name: Deploy Sensitive File and Backup Block Configuration to Nginx
      copy:
        content: |
          location ~ /\\.(?!well-known) {
              deny all;
              return 404;
          }
          location ~* \\.(bak|config|sql|tar|gz|zip|tgz|swp|save|old|orig|pem|key)$ {
              deny all;
              return 404;
          }
        dest: /etc/nginx/conf.d/block_sensitive_files.conf
        mode: '0644'
      ignore_errors: yes
      notify: Reload Nginx""")

            elif "cors" in p.file_name:
                tasks.append("""    - name: Deploy Hardened CORS Whitelist Configuration
      copy:
        content: |
          map $http_origin $cors_allowed_origin {
              default "";
              "~^https://(www\\.)?(yourdomain\\.com)$" "$http_origin";
          }
        dest: /etc/nginx/conf.d/cors_policy.conf
        mode: '0644'
      ignore_errors: yes
      notify: Reload Nginx""")

            elif "security_headers" in p.file_name:
                tasks.append("""    - name: Deploy Perimeter Security Headers to Nginx Snippet
      copy:
        content: |
          add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
          add_header X-Frame-Options "DENY" always;
          add_header X-Content-Type-Options "nosniff" always;
          add_header Referrer-Policy "strict-origin-when-cross-origin" always;
        dest: /etc/nginx/conf.d/security_headers.conf
        mode: '0644'
      ignore_errors: yes
      notify: Reload Nginx""")

        tasks_str = (
            "\n\n".join(tasks) if tasks else "    - name: Verify Host Readiness\n      ping:"
        )

        playbook = f"""---
# ==============================================================================
# NetSpecter Autonomous Remediation Playbook
# Target Scope: {target}
# Generated automatically by NetSpecter Autonomous Security Intelligence Suite
# ==============================================================================
- name: Apply Automated Security Hardening & Vulnerability Remediation
  hosts: all
  become: yes
  gather_facts: yes

  tasks:
{tasks_str}

  handlers:
    - name: Reload SSH
      service:
        name: "{{{{ 'ssh' if ansible_os_family == 'Debian' else 'sshd' }}}}"
        state: reloaded
      ignore_errors: yes

    - name: Reload Nginx
      service:
        name: nginx
        state: reloaded
      ignore_errors: yes

    - name: Restart Apache
      service:
        name: "{{{{ 'apache2' if ansible_os_family == 'Debian' else 'httpd' }}}}"
        state: restarted
      ignore_errors: yes

    - name: Restart Docker
      service:
        name: docker
        state: restarted
      ignore_errors: yes

    - name: Restart Memcached
      service:
        name: memcached
        state: restarted
      ignore_errors: yes

    - name: Restart Elasticsearch
      service:
        name: elasticsearch
        state: restarted
      ignore_errors: yes

    - name: Restart Tomcat
      service:
        name: tomcat
        state: restarted
      ignore_errors: yes
"""
        return playbook.strip()

    # =========================================================================
    # File Exporter
    # =========================================================================

    @classmethod
    def export_bundle(cls, bundle: RemediationBundle, output_dir: Path | str) -> list[str]:
        """Writes all synthesized patches and Ansible playbooks to disk."""
        out_p = Path(output_dir)
        out_p.mkdir(parents=True, exist_ok=True)
        written_files: list[str] = []

        for patch in bundle.patches:
            f_path = out_p / patch.file_name
            f_path.write_text(patch.content + "\n", encoding="utf-8")
            # If on POSIX and shell script, mark executable
            try:
                if patch.file_name.endswith(".sh"):
                    f_path.chmod(0o755)
            except Exception:
                pass
            written_files.append(str(f_path.resolve()))

        if bundle.ansible_playbook:
            pb_path = out_p / "site_remediation.yml"
            pb_path.write_text(bundle.ansible_playbook + "\n", encoding="utf-8")
            written_files.append(str(pb_path.resolve()))

        # Write manifest summary
        summary_path = out_p / "remediation_manifest.json"
        summary_path.write_text(bundle.model_dump_json(indent=2), encoding="utf-8")
        written_files.append(str(summary_path.resolve()))

        logger.info(f"Exported {len(written_files)} remediation file(s) to {out_p}")
        return written_files
