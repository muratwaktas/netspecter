"""
NetSpecter Sensitive File & Information Disclosure Auditor.
Checks for unintentionally exposed repository metadata (.git), configuration files (.env),
and administrative diagnostic endpoints.
"""

from __future__ import annotations

import asyncio
from urllib.parse import urljoin

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

SENSITIVE_PATHS = [
    {
        "path": "/.git/HEAD",
        "match": "ref: refs/",
        "title": "Exposed Git Repository Metadata (.git/HEAD)",
        "severity": RiskSeverity.HIGH,
        "description": "The .git repository is publicly accessible, allowing attackers to download source code, commit history, and potential hardcoded credentials.",
        "owasp_tag": "A05:2021-Security Misconfiguration",
        "cwe_id": "CWE-538",
        "remediation": "Block access to .git and hidden directories in your web server / reverse proxy rules.",
    },
    {
        "path": "/.git/config",
        "match": "[core]",
        "title": "Exposed Git Repository Configuration (.git/config)",
        "severity": RiskSeverity.HIGH,
        "description": "The .git configuration file is accessible, revealing remote repository URLs and repository branch layouts.",
        "owasp_tag": "A05:2021-Security Misconfiguration",
        "cwe_id": "CWE-538",
        "remediation": "Deny public access to all dotfiles (.git, .svn, .env) in your reverse proxy (Nginx, Apache, Caddy).",
    },
    {
        "path": "/.env",
        "match": "=",
        "title": "Exposed Environment Configuration File (.env)",
        "severity": RiskSeverity.CRITICAL,
        "description": "The application's .env file is publicly accessible, exposing database passwords, API keys, and internal secrets.",
        "owasp_tag": "A05:2021-Security Misconfiguration",
        "cwe_id": "CWE-538",
        "remediation": "Move .env files outside of the public web root and deny access to all dotfiles in server configuration.",
    },
    {
        "path": "/.env.local",
        "match": "=",
        "title": "Exposed Local Environment File (.env.local)",
        "severity": RiskSeverity.CRITICAL,
        "description": "Development/local environment configuration file is publicly exposed with secrets and API credentials.",
        "owasp_tag": "A05:2021-Security Misconfiguration",
        "cwe_id": "CWE-538",
        "remediation": "Ensure deployment pipelines exclude .env.local and all local configuration overrides.",
    },
    {
        "path": "/docker-compose.yml",
        "match": "services:",
        "title": "Exposed Docker Compose Configuration (docker-compose.yml)",
        "severity": RiskSeverity.HIGH,
        "description": "Docker Compose infrastructure definition is publicly reachable, disclosing internal services, ports, and environment variables.",
        "owasp_tag": "A05:2021-Security Misconfiguration",
        "cwe_id": "CWE-552",
        "remediation": "Remove orchestration files from the web root and restrict web server document root strictly to public static assets.",
    },
    {
        "path": "/swagger.json",
        "match": "swagger",
        "title": "Public Swagger API Documentation (/swagger.json)",
        "severity": RiskSeverity.LOW,
        "description": "Swagger 2.0 API documentation definition is publicly exposed, providing attackers with a comprehensive map of all endpoints, parameters, and schemas.",
        "owasp_tag": "A05:2021-Security Misconfiguration",
        "cwe_id": "CWE-200",
        "remediation": "Place internal API documentation behind authentication in production environments.",
    },
    {
        "path": "/openapi.json",
        "match": "openapi",
        "title": "Public OpenAPI Specification (/openapi.json)",
        "severity": RiskSeverity.LOW,
        "description": "OpenAPI 3.0 specification is publicly accessible without authentication.",
        "owasp_tag": "A05:2021-Security Misconfiguration",
        "cwe_id": "CWE-200",
        "remediation": "Disable OpenAPI documentation endpoints in production or enforce administrative authentication.",
    },
    {
        "path": "/actuator/health",
        "match": "status",
        "title": "Exposed Spring Boot Actuator Endpoint (/actuator/health)",
        "severity": RiskSeverity.LOW,
        "description": "Spring Boot actuator monitoring endpoint is publicly reachable.",
        "owasp_tag": "A05:2021-Security Misconfiguration",
        "cwe_id": "CWE-200",
        "remediation": "Configure management.endpoints.web.exposure.exclude=* or bind Actuators to an internal-only port.",
    },
    {
        "path": "/phpinfo.php",
        "match": "PHP Version",
        "title": "Exposed PHP Information Diagnostic (phpinfo.php)",
        "severity": RiskSeverity.MEDIUM,
        "description": "phpinfo() page exposes detailed server environment variables, compiled modules, extensions, and file paths.",
        "owasp_tag": "A05:2021-Security Misconfiguration",
        "cwe_id": "CWE-200",
        "remediation": "Delete debug scripts like phpinfo.php from production environments immediately.",
    },
    {
        "path": "/server-status",
        "match": "Apache Server Status",
        "title": "Exposed Apache Server Status Page (/server-status)",
        "severity": RiskSeverity.LOW,
        "description": "The Apache mod_status page reveals active client requests, internal IP addresses, and system load.",
        "owasp_tag": "A05:2021-Security Misconfiguration",
        "cwe_id": "CWE-200",
        "remediation": "Restrict /server-status access to localhost only (Require local) in Apache configuration.",
    },
    {
        "path": "/actuator/env",
        "match": "propertySources",
        "title": "Exposed Spring Boot Environment (/actuator/env)",
        "severity": RiskSeverity.CRITICAL,
        "description": "Spring Boot /actuator/env endpoint discloses active environment variables, database credentials, and cloud API keys.",
        "owasp_tag": "A05:2021-Security Misconfiguration",
        "cwe_id": "CWE-200",
        "remediation": "Disable sensitive actuators or secure them under Spring Security role-based authorization.",
    },
    {
        "path": "/actuator",
        "match": "_links",
        "title": "Exposed Spring Boot Actuator Discovery (/actuator)",
        "severity": RiskSeverity.MEDIUM,
        "description": "Spring Boot Actuator root endpoint discloses all enabled administrative and monitoring endpoints.",
        "owasp_tag": "A05:2021-Security Misconfiguration",
        "cwe_id": "CWE-200",
        "remediation": "Set management.endpoints.web.exposure.exclude=* or isolate actuator to management-only internal ports.",
    },
    {
        "path": "/.docker/config.json",
        "match": "auths",
        "title": "Exposed Docker Registry Configuration (/.docker/config.json)",
        "severity": RiskSeverity.CRITICAL,
        "description": "Docker configuration file is publicly accessible, potentially exposing base64-encoded registry credentials.",
        "owasp_tag": "A05:2021-Security Misconfiguration",
        "cwe_id": "CWE-552",
        "remediation": "Deny web access to dotfiles and never store container daemon configs inside public directories.",
    },
    {
        "path": "/main.js.map",
        "match": '"sources":',
        "title": "Exposed Production JavaScript Source Map (/main.js.map)",
        "severity": RiskSeverity.MEDIUM,
        "description": "Frontend JavaScript source map files are deployed to production, allowing attackers to reconstruct full unminified source code, internal comments, and private API endpoints.",
        "owasp_tag": "A05:2021-Security Misconfiguration",
        "cwe_id": "CWE-540",
        "remediation": "Configure frontend build tools (Webpack, Vite, Rollup) to exclude source maps from public production builds.",
    },
    {
        "path": "/v3/api-docs",
        "match": "openapi",
        "title": "Public SpringDoc OpenAPI 3 (/v3/api-docs)",
        "severity": RiskSeverity.LOW,
        "description": "SpringDoc /v3/api-docs endpoint reveals all API endpoints, models, and parameter constraints without authentication.",
        "owasp_tag": "A05:2021-Security Misconfiguration",
        "cwe_id": "CWE-200",
        "remediation": "Restrict API documentation endpoints behind authentication in production.",
    },
]


async def audit_information_disclosure(
    client: httpx.AsyncClient,
    base_url: str,
) -> list[WebFinding]:
    """
    Asynchronously checks standard paths for information disclosure.
    Employs calibration probing to prevent false positives on Single Page Applications (SPAs).
    """
    findings: list[WebFinding] = []

    # SPA Calibration Probe: detect catch-all 200 routing on non-existent endpoints
    is_spa_catchall = False
    calib_len = 0
    try:
        calib_url = urljoin(base_url, "/_netspecter_calib_probe_9f1a2")
        calib_resp = await client.get(calib_url, timeout=3.0)
        if calib_resp.status_code == 200:
            is_spa_catchall = True
            calib_len = len(calib_resp.text)
    except Exception:
        pass

    async def _check_path(spec: dict) -> WebFinding | None:
        target_path = spec["path"]
        url = urljoin(base_url, target_path)
        try:
            resp = await client.get(url, timeout=3.0)
            if resp.status_code == 200 and spec["match"] in resp.text:
                # If SPA catch-all is active, verify response differs significantly from fallback HTML
                if is_spa_catchall and abs(len(resp.text) - calib_len) < 50:
                    return None

                return WebFinding(
                    category="Information Disclosure",
                    title=spec["title"],
                    severity=spec["severity"],
                    endpoint=url,
                    description=spec["description"],
                    evidence=f"HTTP 200 OK containing '{spec['match']}': {resp.text[:120]}...",
                    remediation=spec["remediation"],
                    owasp_tag=spec["owasp_tag"],
                    cwe_id=spec["cwe_id"],
                )
        except Exception:
            pass
        return None

    tasks = [_check_path(spec) for spec in SENSITIVE_PATHS]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    for res in results:
        if isinstance(res, WebFinding):
            findings.append(res)

    # Check robots.txt for interesting disallows
    try:
        robots_url = urljoin(base_url, "/robots.txt")
        robots_resp = await client.get(robots_url, timeout=3.0)
        if robots_resp.status_code == 200 and "disallow" in robots_resp.text.lower():
            disallowed = [
                line.split(":", 1)[1].strip()
                for line in robots_resp.text.splitlines()
                if line.lower().startswith("disallow:") and len(line.split(":", 1)) > 1
            ]
            disallowed = [p for p in disallowed if p and p != "/"]
            if disallowed:
                findings.append(
                    WebFinding(
                        category="Information Disclosure",
                        title="Robots.txt Disclosed Sensitive Paths",
                        severity=RiskSeverity.INFO,
                        endpoint=robots_url,
                        description=(
                            f"robots.txt lists {len(disallowed)} restricted path(s) ({', '.join(disallowed[:4])}). "
                            "While intended for web crawlers, attackers actively inspect robots.txt to discover hidden admin panels."
                        ),
                        evidence=f"Disallow entries: {', '.join(disallowed[:6])}",
                        remediation="Ensure sensitive administrative interfaces enforce strict authentication and access control regardless of robots.txt.",
                        owasp_tag="A01:2021-Broken Access Control",
                        cwe_id="CWE-200",
                    )
                )
    except Exception:
        pass

    return findings
