"""
Unit tests for NetSpecter Autonomous Remediation & Patch Synthesizer Engine.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from netspecter.core.models import RiskSeverity, WebFinding
from netspecter.remediation.engine import AutonomousRemediationEngine
from netspecter.remediation.models import PatchType


def test_remediation_synthesizes_cve_2024_6387_regresshion():
    finding = WebFinding(
        id="find-ssh-1",
        title="OpenSSH RegreSSHion RCE Vulnerability (CVE-2024-6387)",
        severity=RiskSeverity.CRITICAL,
        endpoint="192.168.1.10:22",
        cve_id="CVE-2024-6387",
        is_cisa_kev=True,
    )

    bundle = AutonomousRemediationEngine.synthesize_patches([finding], target="192.168.1.10")
    assert bundle.total_patches >= 1

    patch = next(p for p in bundle.patches if p.cve_id == "CVE-2024-6387")
    assert patch.patch_type == PatchType.BASH_SCRIPT
    assert "LoginGraceTime 0" in patch.content
    assert "sshd -t" in patch.content
    assert "remediate_cve_2024_6387_regresshion.sh" in patch.file_name
    assert "sshd -T" in patch.verification_command


def test_remediation_synthesizes_terrapin_mitigation():
    finding = WebFinding(
        id="find-ssh-2",
        title="SSH Protocol Prefix Truncation Attack (Terrapin) (CVE-2023-48795)",
        severity=RiskSeverity.MEDIUM,
        endpoint="192.168.1.10:22",
        cve_id="CVE-2023-48795",
    )

    bundle = AutonomousRemediationEngine.synthesize_patches([finding], target="192.168.1.10")
    patch = next(p for p in bundle.patches if p.cve_id == "CVE-2023-48795")
    assert "aes256-gcm@openssh.com" in patch.content
    assert "remediate_cve_2023_48795_terrapin.sh" in patch.file_name


def test_remediation_synthesizes_apache_and_headers():
    findings = [
        WebFinding(
            id="find-apache-1",
            title="Apache HTTP Server Path Traversal & RCE (CVE-2021-41773)",
            severity=RiskSeverity.CRITICAL,
            endpoint="10.0.0.5:80",
            cve_id="CVE-2021-41773",
        ),
        WebFinding(
            id="find-sec-headers",
            title="Missing HSTS and Security Headers",
            severity=RiskSeverity.LOW,
            endpoint="https://example.corp",
        ),
    ]

    bundle = AutonomousRemediationEngine.synthesize_patches(findings, target="example.corp")
    assert any(p.cve_id == "CVE-2021-41773" for p in bundle.patches)
    assert any("security_headers" in p.file_name for p in bundle.patches)
    header_patch = next(p for p in bundle.patches if "security_headers" in p.file_name)
    assert "Strict-Transport-Security" in header_patch.content
    assert "Content-Security-Policy" in header_patch.content


def test_remediation_generates_ansible_playbook():
    findings = [
        WebFinding(
            id="find-ssh-1",
            title="OpenSSH RegreSSHion RCE Vulnerability (CVE-2024-6387)",
            severity=RiskSeverity.CRITICAL,
            endpoint="192.168.1.10:22",
            cve_id="CVE-2024-6387",
        ),
    ]

    bundle = AutonomousRemediationEngine.synthesize_patches(findings, target="prod.corp")
    assert bundle.ansible_playbook is not None
    assert "Mitigate OpenSSH RegreSSHion" in bundle.ansible_playbook
    assert "LoginGraceTime 0" in bundle.ansible_playbook
    assert "Reload SSH" in bundle.ansible_playbook


def test_remediation_export_bundle():
    finding = WebFinding(
        id="find-h2",
        title="HTTP/2 Rapid Reset DoS (CVE-2023-44487)",
        severity=RiskSeverity.MEDIUM,
        endpoint="https://api.corp",
        cve_id="CVE-2023-44487",
    )

    with tempfile.TemporaryDirectory() as tmp_dir:
        bundle = AutonomousRemediationEngine.synthesize_patches(
            [finding], target="api.corp", output_dir=tmp_dir
        )
        assert bundle.total_patches >= 1
        out_p = Path(tmp_dir)

        assert (out_p / "h2_rapid_reset_mitigation.conf").exists()
        assert (out_p / "site_remediation.yml").exists()
        assert (out_p / "remediation_manifest.json").exists()


def test_remediation_synthesizes_docker_memcached_elastic_backup_cors():
    findings = [
        WebFinding(
            id="f-docker",
            title="Unauthenticated Docker Daemon API Exposure",
            severity=RiskSeverity.CRITICAL,
            endpoint="10.0.0.10:2375",
        ),
        WebFinding(
            id="f-memcached",
            title="Memcached UDP Amplification Factor (CVE-2018-1000115)",
            severity=RiskSeverity.HIGH,
            endpoint="10.0.0.10:11211",
            cve_id="CVE-2018-1000115",
        ),
        WebFinding(
            id="f-elastic",
            title="Elasticsearch Unauthenticated Cluster Exposure",
            severity=RiskSeverity.HIGH,
            endpoint="10.0.0.10:9200",
        ),
        WebFinding(
            id="f-backup",
            title="Exposed Database Dump and Sensitive Backup .sql",
            severity=RiskSeverity.HIGH,
            endpoint="https://example.com/backup.sql",
        ),
        WebFinding(
            id="f-cors",
            title="Permissive Wildcard Access-Control-Allow-Origin CORS",
            severity=RiskSeverity.MEDIUM,
            endpoint="https://example.com/api",
        ),
    ]

    bundle = AutonomousRemediationEngine.synthesize_patches(findings, target="10.0.0.10")
    assert bundle.total_patches == 5

    file_names = [p.file_name for p in bundle.patches]
    assert "remediate_docker_unauthenticated_daemon.sh" in file_names
    assert "remediate_memcached_cve_2018_1000115.sh" in file_names
    assert "remediate_elasticsearch_exposure.sh" in file_names
    assert "block_sensitive_files.conf" in file_names
    assert "harden_cors_policy.conf" in file_names

    # Check Ansible playbook contains corresponding tasks
    pb = bundle.ansible_playbook or ""
    assert "Harden Docker Daemon Socket" in pb
    assert "Mitigate Memcached UDP Amplification" in pb
    assert "Enable Elasticsearch Native Security" in pb
    assert "Deploy Sensitive File and Backup Block" in pb
    assert "Deploy Hardened CORS Whitelist" in pb
    assert "Restart Docker" in pb
    assert "Restart Memcached" in pb
    assert "Restart Elasticsearch" in pb
    assert "Reload Nginx" in pb
