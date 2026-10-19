"""
NetSpecter Backup Artifacts & Sensitive Archive Hunter.
Discovers exposed database dumps (.sql), archive backups (.zip, .tar.gz),
editor swap files (.swp, ~), private encryption keys, and environment backups
with strict heuristic validation to eliminate false-positive custom 404 pages.
"""

from __future__ import annotations

import asyncio
import logging
import re
from urllib.parse import urljoin, urlparse

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

logger = logging.getLogger("netspecter.web.backup_hunter")

STATIC_BACKUP_PATTERNS: list[dict[str, str]] = [
    {
        "path": "backup.zip",
        "type": "zip",
        "title": "Exposed Website Backup Archive (backup.zip)",
        "severity": "CRITICAL",
        "cwe": "CWE-538",
    },
    {
        "path": "site.tar.gz",
        "type": "tar.gz",
        "title": "Exposed Compressed Web Archive (site.tar.gz)",
        "severity": "CRITICAL",
        "cwe": "CWE-538",
    },
    {
        "path": "backup.sql",
        "type": "sql",
        "title": "Exposed Database Dump (backup.sql)",
        "severity": "CRITICAL",
        "cwe": "CWE-538",
    },
    {
        "path": "dump.sql",
        "type": "sql",
        "title": "Exposed Database Dump (dump.sql)",
        "severity": "CRITICAL",
        "cwe": "CWE-538",
    },
    {
        "path": "database.sql",
        "type": "sql",
        "title": "Exposed Database Export (database.sql)",
        "severity": "CRITICAL",
        "cwe": "CWE-538",
    },
    {
        "path": "config.php.bak",
        "type": "bak",
        "title": "Exposed PHP Configuration Backup (config.php.bak)",
        "severity": "HIGH",
        "cwe": "CWE-538",
    },
    {
        "path": "wp-config.php.bak",
        "type": "bak",
        "title": "Exposed WordPress Configuration Backup (wp-config.php.bak)",
        "severity": "CRITICAL",
        "cwe": "CWE-538",
    },
    {
        "path": "web.config.bak",
        "type": "bak",
        "title": "Exposed IIS Configuration Backup (web.config.bak)",
        "severity": "HIGH",
        "cwe": "CWE-538",
    },
    {
        "path": "id_rsa",
        "type": "key",
        "title": "Exposed SSH Private Key (id_rsa)",
        "severity": "CRITICAL",
        "cwe": "CWE-552",
    },
    {
        "path": "server.key",
        "type": "key",
        "title": "Exposed SSL/TLS Private Key (server.key)",
        "severity": "CRITICAL",
        "cwe": "CWE-552",
    },
    {
        "path": ".env.backup",
        "type": "env",
        "title": "Exposed Environment Backup (.env.backup)",
        "severity": "CRITICAL",
        "cwe": "CWE-538",
    },
]


def generate_candidate_paths(target_url: str) -> list[dict[str, str]]:
    """
    Generates static backup paths combined with domain/hostname-specific contextual candidates.
    For example: target '18mayis.com.tr' generates '18mayis.zip', '18mayis.sql', '18mayis_backup.zip'.
    """
    candidates = list(STATIC_BACKUP_PATTERNS)
    hostname = urlparse(target_url).hostname or ""
    clean_host = re.sub(r"^www\.", "", hostname.lower()) if hostname else ""
    domain_part = clean_host.split(".")[0] if clean_host else ""

    if domain_part and len(domain_part) >= 3 and not domain_part.isdigit():
        contextual = [
            {
                "path": f"{domain_part}.zip",
                "type": "zip",
                "title": f"Domain-Specific Backup Archive ({domain_part}.zip)",
                "severity": "CRITICAL",
                "cwe": "CWE-538",
            },
            {
                "path": f"{domain_part}.sql",
                "type": "sql",
                "title": f"Domain-Specific Database Dump ({domain_part}.sql)",
                "severity": "CRITICAL",
                "cwe": "CWE-538",
            },
            {
                "path": f"{domain_part}_backup.zip",
                "type": "zip",
                "title": f"Domain-Specific Backup Archive ({domain_part}_backup.zip)",
                "severity": "CRITICAL",
                "cwe": "CWE-538",
            },
        ]
        candidates.extend(contextual)

    return candidates


def verify_backup_response(resp: httpx.Response, expected_type: str) -> bool:
    """
    Validates that a 200 OK HTTP response contains authentic backup content
    and is not a disguised custom 404 HTML page.
    """
    if resp.status_code != 200:
        return False

    raw_bytes = resp.content
    if len(raw_bytes) < 8:
        return False

    ct = resp.headers.get("content-type", "").lower()
    text = resp.text[:2000].lower()

    # Reject HTML custom error pages
    if "<html" in text or "<!doctype" in text or "<body" in text:
        return False

    if expected_type == "zip":
        # ZIP magic bytes: PK\x03\x04
        return raw_bytes.startswith(b"PK\x03\x04") or "application/zip" in ct

    elif expected_type == "tar.gz":
        # GZIP magic bytes: \x1f\x8b
        return raw_bytes.startswith(b"\x1f\x8b") or "application/gzip" in ct

    elif expected_type == "sql":
        sql_markers = [
            "create table",
            "insert into",
            "-- mysql dump",
            "postgresql database dump",
            "table structure for table",
            "/*m!",
        ]
        return any(m in text for m in sql_markers)

    elif expected_type == "bak":
        php_markers = ["<?php", "define(", "$db_", "$config", "return [", "database_password"]
        return any(m in text for m in php_markers) or "text/plain" in ct

    elif expected_type == "key":
        key_markers = [
            "-----begin rsa private key-----",
            "-----begin openssh private key-----",
            "-----begin private key-----",
            "-----begin ec private key-----",
        ]
        return any(m in text for m in key_markers)

    elif expected_type == "env":
        return "=" in text and any(
            k in text for k in ["app_key", "db_password", "secret", "token", "aws_"]
        )

    return False


async def audit_backup_artifacts(
    client: httpx.AsyncClient,
    target_url: str,
    concurrency: int = 10,
    timeout: float = 4.0,
) -> list[WebFinding]:
    """
    Audits the target web application for unauthenticated backup archives,
    database dumps, and configuration backups.
    """
    findings: list[WebFinding] = []
    candidates = generate_candidate_paths(target_url)
    sem = asyncio.Semaphore(concurrency)

    async def _check_candidate(item: dict[str, str]) -> None:
        rel_path = item["path"]
        probe_url = urljoin(target_url, rel_path)
        try:
            async with sem:
                resp = await client.get(probe_url, timeout=timeout, follow_redirects=False)
                if verify_backup_response(resp, item["type"]):
                    severity_map = {
                        "CRITICAL": RiskSeverity.CRITICAL,
                        "HIGH": RiskSeverity.HIGH,
                        "MEDIUM": RiskSeverity.MEDIUM,
                        "LOW": RiskSeverity.LOW,
                    }
                    sev = severity_map.get(item["severity"], RiskSeverity.HIGH)
                    findings.append(
                        WebFinding(
                            id=f"backup-{rel_path.replace('.', '_')}",
                            title=item["title"],
                            severity=sev,
                            description=(
                                f"Sensitive backup artifact '{rel_path}' is publicly exposed and downloadable. "
                                f"Response size: {len(resp.content)} bytes. This may leak complete source code, "
                                f"database records, or cryptographic secret keys."
                            ),
                            endpoint=probe_url,
                            owasp_tag="A05:2021-Security Misconfiguration",
                            cwe_id=item["cwe"],
                            remediation=(
                                "Immediately remove the exposed file from the public web server directory. "
                                "Store backups securely outside the document root and configure reverse proxy "
                                "rules (Nginx/Apache) to deny public requests for .bak, .sql, .zip, and .key extensions."
                            ),
                        )
                    )
        except (httpx.RequestError, TimeoutError):
            pass

    tasks = [_check_candidate(c) for c in candidates]
    await asyncio.gather(*tasks)
    return findings
