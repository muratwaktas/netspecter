"""
NetSpecter Integrated Web Security Audit Engine.
Coordinates web vulnerability and configuration audits including headers,
cookies, TLS parameters, sensitive endpoints, and CORS configurations.
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any
from urllib.parse import parse_qs, urlparse

from netspecter.core.models import WebAuditReport, WebFinding
from netspecter.core.standards import evaluate_standards_compliance
from netspecter.web.backup_hunter import audit_backup_artifacts
from netspecter.web.cache_audit import audit_cache_poisoning
from netspecter.web.client import get_async_http_client
from netspecter.web.cmdi_audit import audit_cmdi
from netspecter.web.cookies import audit_cookies
from netspecter.web.cors import audit_cors
from netspecter.web.crlf_audit import audit_crlf_injection
from netspecter.web.disclosure import audit_information_disclosure
from netspecter.web.graphql_audit import audit_graphql_endpoint
from netspecter.web.headers import audit_security_headers
from netspecter.web.idor_audit import audit_idor
from netspecter.web.jwt_audit import audit_jwt
from netspecter.web.mass_assignment_audit import audit_mass_assignment
from netspecter.web.nosqli_audit import audit_nosqli
from netspecter.web.oauth_audit import audit_oauth_endpoint
from netspecter.web.prototype_pollution import audit_endpoint_prototype_pollution
from netspecter.web.race_audit import audit_race_condition
from netspecter.web.redirect_audit import audit_open_redirect
from netspecter.web.smuggling_audit import audit_request_smuggling
from netspecter.web.sqli_audit import audit_sqli
from netspecter.web.ssl_audit import audit_tls_certificate
from netspecter.web.ssrf_audit import audit_ssrf
from netspecter.web.ssrf_validator import audit_ssrf_parameters
from netspecter.web.ssti_audit import audit_ssti
from netspecter.web.traversal_audit import audit_path_traversal
from netspecter.web.websocket_audit import audit_websocket_endpoint
from netspecter.web.xss_audit import audit_xss
from netspecter.web.xxe_audit import audit_xxe

logger = logging.getLogger("netspecter.web.engine")


async def _safe_probe(name: str, coro: Any, max_timeout: float = 6.0) -> list[WebFinding]:
    """Guards an asynchronous sub-auditor with a strict timeout and resilient exception handling."""
    try:
        res = await asyncio.wait_for(coro, timeout=max_timeout)
        return res if isinstance(res, list) else []
    except TimeoutError:
        logger.debug("Sub-audit probe '%s' timed out after %.1fs, skipping.", name, max_timeout)
        return []
    except Exception as exc:
        logger.debug("Sub-audit probe '%s' failed: %s", name, exc)
        return []


def detect_tech_stack(headers: dict[str, str], body_sample: str) -> list[str]:
    """Heuristically detects technologies, CMS, and frameworks from response."""
    tech: set[str] = set()
    headers_lower = {k.lower(): v for k, v in headers.items()}

    server = headers_lower.get("server", "")
    if server:
        tech.add(f"Server: {server}")

    powered_by = headers_lower.get("x-powered-by", "")
    if powered_by:
        tech.add(f"Framework: {powered_by}")

    # Check body for common signatures
    if "wp-content" in body_sample or "wordpress" in body_sample.lower():
        tech.add("CMS: WordPress")
    if "drupal" in body_sample.lower():
        tech.add("CMS: Drupal")
    if "react" in body_sample.lower() or 'id="root"' in body_sample:
        tech.add("Frontend: React")
    if "vue" in body_sample.lower() or 'id="app"' in body_sample:
        tech.add("Frontend: Vue.js")
    if "bootstrap" in body_sample.lower():
        tech.add("CSS: Bootstrap")
    if "tailwind" in body_sample.lower():
        tech.add("CSS: Tailwind CSS")
    if "laravel" in body_sample.lower() or "laravel_session" in str(headers):
        tech.add("Framework: Laravel")
    if "django" in body_sample.lower() or "csrftoken" in str(headers):
        tech.add("Framework: Django")

    return sorted(tech)


async def audit_web_target(
    target_url: str,
    check_disclosure: bool = True,
    check_cors: bool = True,
    check_graphql: bool = True,
    check_crlf: bool = True,
    check_ssti: bool = True,
    check_redirects: bool = True,
    check_standards: bool = True,
    check_prototype_pollution: bool = True,
    check_jwt: bool = True,
    check_xss: bool = True,
    check_sqli: bool = True,
    check_nosqli: bool = True,
    check_cmdi: bool = True,
    check_traversal: bool = True,
    check_ssrf: bool = True,
    check_xxe: bool = True,
    check_smuggling: bool = True,
    check_cache: bool = True,
    check_websocket: bool = True,
    check_idor: bool = True,
    check_race: bool = True,
    check_oauth: bool = True,
    check_backup_artifacts: bool = True,
    check_mass_assignment: bool = True,
    timeout: float = 8.0,
    headers: list[str] | dict[str, str] | None = None,
    cookies: list[str] | str | dict[str, str] | None = None,
    proxy: str | None = None,
    http2: bool = True,
    retries: int = 3,
) -> WebAuditReport:
    """
    Executes a comprehensive, non-destructive web security audit against target_url.
    Supports authenticated audits (custom headers/cookies), HTTP/2, and resilient retry.
    """
    # Normalize URL scheme
    if not target_url.startswith(("http://", "https://")):
        target_url = f"https://{target_url}"

    parsed = urlparse(target_url)
    report = WebAuditReport(target_url=target_url)
    findings: list[WebFinding] = []

    async with get_async_http_client(
        verify_ssl=False,
        timeout=timeout,
        proxy=proxy,
        http2=http2,
        headers=headers,
        cookies=cookies,
        max_retries=retries,
    ) as client:
        resp_headers: dict[str, str] = {}
        final_url: str | None = None
        try:
            resp = await client.get(target_url)
            final_url = str(resp.url)
            report.status_code = resp.status_code
            report.server_banner = resp.headers.get("server")
            resp_headers = dict(resp.headers)

            # Detect technologies
            report.tech_stack = detect_tech_stack(resp_headers, resp.text[:10000])

            # 1. Audit Security Headers
            h_audits, h_findings = audit_security_headers(resp, target_url)
            report.headers_audit = h_audits
            findings.extend(h_findings)

            # 2. Audit Cookies
            c_audits, c_findings = audit_cookies(resp, target_url)
            report.cookies_audit = c_audits
            findings.extend(c_findings)

            # 10. Automatic Discovered JWT Token Auditing (Synchronous)
            if check_jwt:
                jwt_regex = re.compile(
                    r"ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
                )
                discovered_tokens: set[str] = set(jwt_regex.findall(resp.text))
                for header_val in resp_headers.values():
                    discovered_tokens.update(jwt_regex.findall(header_val))
                for tok in list(discovered_tokens)[:3]:
                    jwt_findings = audit_jwt(tok, endpoint=f"{target_url} (JWT Token)")
                    findings.extend(jwt_findings)

            # 11. Audit SSRF parameters in target URL
            parsed_query = parse_qs(parsed.query)
            flat_params: dict[str, str] = {}
            if parsed_query:
                flat_params = {k: v[0] for k, v in parsed_query.items() if v}
            else:
                # Heuristically extract controllable input parameters from DOM forms when URL query is absent
                form_inputs = re.findall(
                    r'<input[^>]+name=["\']([^"\']+)["\']', resp.text, re.IGNORECASE
                )
                for inp_name in form_inputs:
                    inp_clean = inp_name.strip()
                    if inp_clean and not any(
                        skip in inp_clean.lower()
                        for skip in ["csrf", "token", "__", "submit", "btn"]
                    ):
                        flat_params[inp_clean] = "1"
                        if len(flat_params) >= 5:
                            break

            # 11a. Passive parameter naming SSRF validation (Synchronous)
            if flat_params:
                ssrf_passive_findings = audit_ssrf_parameters(target_url, flat_params)
                findings.extend(ssrf_passive_findings)

            # Execute all active network security probes concurrently with strict timeout shielding
            probe_timeout = max(3.0, min(timeout, 8.0))
            probe_tasks: list[Any] = []

            # 3. Audit CORS
            if check_cors:
                probe_tasks.append(
                    _safe_probe("CORS", audit_cors(client, target_url), max_timeout=probe_timeout)
                )

            # 4. Audit Information Disclosure
            if check_disclosure:
                probe_tasks.append(
                    _safe_probe(
                        "Disclosure",
                        audit_information_disclosure(client, target_url),
                        max_timeout=probe_timeout,
                    )
                )

            # 5. Audit GraphQL Introspection & Amplification
            if check_graphql:
                probe_tasks.append(
                    _safe_probe(
                        "GraphQL",
                        audit_graphql_endpoint(client, target_url),
                        max_timeout=probe_timeout,
                    )
                )

            # 6. Audit CRLF Injection / Response Splitting
            if check_crlf:
                probe_tasks.append(
                    _safe_probe(
                        "CRLF", audit_crlf_injection(client, target_url), max_timeout=probe_timeout
                    )
                )

            # 7. Audit Server-Side Template Injection (SSTI)
            if check_ssti:
                probe_tasks.append(
                    _safe_probe("SSTI", audit_ssti(client, target_url), max_timeout=probe_timeout)
                )

            # 8. Audit Open Redirect vulnerabilities
            if check_redirects:
                probe_tasks.append(
                    _safe_probe(
                        "Redirects",
                        audit_open_redirect(client, target_url),
                        max_timeout=probe_timeout,
                    )
                )

            # 9. Audit Prototype Pollution
            if check_prototype_pollution:
                probe_tasks.append(
                    _safe_probe(
                        "PrototypePollution",
                        audit_endpoint_prototype_pollution(client, target_url),
                        max_timeout=probe_timeout,
                    )
                )

            # 11b. Active multi-cloud SSRF probing
            if check_ssrf and flat_params:
                probe_tasks.append(
                    _safe_probe(
                        "SSRF",
                        audit_ssrf(client, target_url, params=flat_params),
                        max_timeout=probe_timeout,
                    )
                )

            # 11c. Active XML External Entity (XXE) probing
            if check_xxe:
                probe_tasks.append(
                    _safe_probe(
                        "XXE",
                        audit_xxe(
                            client, target_url, params=flat_params or None, response_body=resp.text
                        ),
                        max_timeout=probe_timeout,
                    )
                )

            # 12. Audit Cross-Site Scripting (Reflected & DOM XSS)
            if check_xss:
                probe_tasks.append(
                    _safe_probe(
                        "XSS",
                        audit_xss(
                            client, target_url, response_body=resp.text, params=flat_params or None
                        ),
                        max_timeout=probe_timeout,
                    )
                )

            # 13. Audit SQL Injection
            if check_sqli and flat_params:
                probe_tasks.append(
                    _safe_probe(
                        "SQLi",
                        audit_sqli(client, target_url, params=flat_params),
                        max_timeout=probe_timeout,
                    )
                )

            # 13b. Audit NoSQL Injection
            if check_nosqli and flat_params:
                probe_tasks.append(
                    _safe_probe(
                        "NoSQLi",
                        audit_nosqli(client, target_url, params=flat_params),
                        max_timeout=probe_timeout,
                    )
                )

            # 14. Audit OS Command Injection (CMDi)
            if check_cmdi and flat_params:
                probe_tasks.append(
                    _safe_probe(
                        "CMDi",
                        audit_cmdi(client, target_url, params=flat_params),
                        max_timeout=probe_timeout,
                    )
                )

            # 15. Audit Path Traversal & Local File Inclusion (LFI)
            if check_traversal and flat_params:
                probe_tasks.append(
                    _safe_probe(
                        "Traversal",
                        audit_path_traversal(client, target_url, params=flat_params),
                        max_timeout=probe_timeout,
                    )
                )

            # 16. Audit Web Cache Poisoning & Web Cache Deception (WCD)
            if check_cache:
                probe_tasks.append(
                    _safe_probe(
                        "Cache",
                        audit_cache_poisoning(client, target_url),
                        max_timeout=probe_timeout,
                    )
                )

            # 17. Audit HTTP Request Smuggling (HRS Desync)
            if check_smuggling:
                probe_tasks.append(
                    _safe_probe(
                        "Smuggling",
                        audit_request_smuggling(target_url, timeout=min(probe_timeout, 3.0)),
                        max_timeout=probe_timeout,
                    )
                )

            # 18. Audit WebSockets & Cross-Site WebSocket Hijacking (CSWSH)
            if check_websocket:
                probe_tasks.append(
                    _safe_probe(
                        "WebSocket",
                        audit_websocket_endpoint(client, target_url),
                        max_timeout=probe_timeout,
                    )
                )

            # 19. Audit Broken Object Level Authorization (BOLA / IDOR)
            if check_idor:
                probe_tasks.append(
                    _safe_probe(
                        "IDOR",
                        audit_idor(client, target_url, params=flat_params or None),
                        max_timeout=probe_timeout,
                    )
                )

            # 20. Audit Concurrency & Race Conditions (TOCTOU)
            if check_race:
                probe_tasks.append(
                    _safe_probe(
                        "RaceCondition",
                        audit_race_condition(client, target_url),
                        max_timeout=probe_timeout,
                    )
                )

            # 21. Audit OAuth 2.0 & OpenID Connect (OIDC)
            if check_oauth:
                probe_tasks.append(
                    _safe_probe(
                        "OAuth",
                        audit_oauth_endpoint(client, target_url, params=flat_params or None),
                        max_timeout=probe_timeout,
                    )
                )

            # 22. Audit Backup Artifacts & Sensitive Archives
            if check_backup_artifacts:
                probe_tasks.append(
                    _safe_probe(
                        "BackupHunter",
                        audit_backup_artifacts(client, target_url),
                        max_timeout=probe_timeout,
                    )
                )

            # 23. Audit API Mass Assignment & Parameter Pollution
            if check_mass_assignment:
                probe_tasks.append(
                    _safe_probe(
                        "MassAssignment",
                        audit_mass_assignment(client, target_url),
                        max_timeout=probe_timeout,
                    )
                )

            if probe_tasks:
                sub_results = await asyncio.gather(*probe_tasks, return_exceptions=True)
                for res in sub_results:
                    if isinstance(res, list):
                        findings.extend(res)

        except Exception as e:
            # If target unreachable, record error state
            report.status_code = 0
            report.server_banner = f"Connection failed: {e}"

        # 8. Audit TLS/SSL if HTTPS and target was reachable
        parsed = urlparse(target_url)
        is_https = parsed.scheme == "https" or (
            final_url is not None and final_url.startswith("https://")
        )
        if is_https and report.status_code != 0:
            tls_target = (
                final_url if (final_url and final_url.startswith("https://")) else target_url
            )
            try:
                tls_info, tls_findings = await asyncio.wait_for(
                    audit_tls_certificate(tls_target, timeout=min(timeout, 4.0)),
                    timeout=min(timeout, 4.0) + 1.0,
                )
                report.tls_audit = tls_info
                findings.extend(tls_findings)
            except Exception as e:
                logger.debug("TLS certificate audit failed: %s", e)

        # 9. Evaluate Enterprise Security Standards (ASVS & Payload CMS Hardening)
        if check_standards:
            comp_report = evaluate_standards_compliance(target_url, findings, resp_headers)
            findings.extend(comp_report.findings)

    report.findings = findings
    return report
