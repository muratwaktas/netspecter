"""
NetSpecter Enterprise OAuth 2.0 & OpenID Connect (OIDC) Security Auditor.
Evaluates authorization servers, SSO identity gateways, and client implementations for:
- Missing or static 'state' parameter (OAuth CSRF & Session Fixation).
- Permissive 'redirect_uri' validation bypasses (Authorization Code & Token Leakage).
- Insecure Implicit Flow usage (response_type=token without PKCE).
- Missing Proof Key for Code Exchange (PKCE / RFC 7636) enforcement.
- OpenID Connect Discovery ('/.well-known/openid-configuration') metadata vulnerabilities (e.g. 'none' algorithm).
Standardized against OWASP API1:2023, OWASP A01:2021, RFC 6749, RFC 7636, and CWE-287 / CWE-352 / CWE-601.
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

logger = logging.getLogger("netspecter.web.oauth_audit")

# Well-known OpenID Connect and OAuth discovery endpoints
OIDC_DISCOVERY_PATHS = [
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
    "/oauth2/.well-known/openid-configuration",
    "/auth/.well-known/openid-configuration",
]

# Common OAuth authorization endpoints
COMMON_AUTH_PATHS = [
    "/oauth/authorize",
    "/oauth2/authorize",
    "/oauth2/v1/authorize",
    "/authorize",
    "/login/oauth/authorize",
    "/api/v1/auth/authorize",
    "/auth/realms/master/protocol/openid-connect/auth",
]


async def audit_oidc_discovery(
    client: httpx.AsyncClient,
    base_url: str,
) -> list[WebFinding]:
    """Audits OpenID Connect discovery endpoints for cryptographic and protocol misconfigurations."""
    findings: list[WebFinding] = []
    base = base_url.rstrip("/")

    for path in OIDC_DISCOVERY_PATHS:
        url = f"{base}{path}"
        try:
            resp = await client.get(url, timeout=4.0)
            if (
                resp.status_code == 200
                and "application/json" in resp.headers.get("content-type", "").lower()
            ):
                data: dict[str, Any] = resp.json()
                if "authorization_endpoint" not in data and "issuer" not in data:
                    continue

                # 1. Check for insecure 'none' signing algorithm support
                algs = (
                    data.get("id_token_signing_alg_values_supported")
                    or data.get("token_endpoint_auth_signing_alg_values_supported")
                    or []
                )
                if isinstance(algs, list) and any(str(a).lower() == "none" for a in algs):
                    findings.append(
                        WebFinding(
                            title="OIDC Provider Supports Insecure 'none' Algorithm",
                            severity=RiskSeverity.CRITICAL,
                            category="Authentication",
                            cwe_id="CWE-327",
                            owasp_tag="A02:2021-Cryptographic Failures",
                            endpoint=url,
                            description=(
                                f"The OpenID Connect discovery metadata at '{url}' explicitly advertises support for the 'none' "
                                "signing algorithm in 'id_token_signing_alg_values_supported'. An attacker can forge unsigned "
                                "ID tokens with arbitrary user identities to achieve complete account takeover."
                            ),
                            evidence=f"Discovered configuration: id_token_signing_alg_values_supported={algs}",
                            remediation=(
                                "1. Disable the 'none' signing algorithm in your identity provider configuration.\n"
                                "2. Enforce strong asymmetric algorithms (e.g. RS256, ES256, or EdDSA).\n"
                                "3. Ensure client libraries reject any tokens with 'alg': 'none'."
                            ),
                        )
                    )

                # 2. Check for missing PKCE support
                code_challenge_methods = data.get("code_challenge_methods_supported", [])
                if isinstance(code_challenge_methods, list):
                    if not code_challenge_methods:
                        findings.append(
                            WebFinding(
                                title="OIDC Provider Missing PKCE (RFC 7636) Support",
                                severity=RiskSeverity.MEDIUM,
                                category="Authentication",
                                cwe_id="CWE-287",
                                owasp_tag="A07:2021-Identification and Authentication Failures",
                                endpoint=url,
                                description=(
                                    f"The identity provider at '{url}' does not advertise support for Proof Key for Code Exchange (PKCE). "
                                    "Without PKCE (RFC 7636), public clients (SPAs, mobile apps) are vulnerable to authorization code interception."
                                ),
                                evidence="code_challenge_methods_supported is empty or missing from discovery document.",
                                remediation="Enable and enforce PKCE with S256 code challenge method on all authorization flows.",
                            )
                        )
                    elif "S256" not in code_challenge_methods and "plain" in code_challenge_methods:
                        findings.append(
                            WebFinding(
                                title="OIDC Provider Only Supports Insecure 'plain' PKCE Method",
                                severity=RiskSeverity.HIGH,
                                category="Authentication",
                                cwe_id="CWE-327",
                                owasp_tag="A02:2021-Cryptographic Failures",
                                endpoint=url,
                                description=(
                                    f"The identity provider at '{url}' supports the 'plain' PKCE method without mandating SHA-256 ('S256'). "
                                    "The 'plain' transform transmits the unhashed verifier in query parameters, failing to protect against MITM interception."
                                ),
                                evidence=f"code_challenge_methods_supported: {code_challenge_methods}",
                                remediation="Mandate 'S256' as the required code_challenge_method and disable 'plain'.",
                            )
                        )

                # Discovered valid OIDC document; no need to check other discovery aliases
                break
        except (httpx.RequestError, ValueError) as exc:
            logger.debug("OIDC discovery probe error at %s: %s", url, exc)

    return findings


async def audit_oauth_endpoint(
    client: httpx.AsyncClient,
    target_url: str,
    params: dict[str, str] | None = None,
) -> list[WebFinding]:
    """
    Audits an OAuth 2.0 authorization endpoint or target application for OAuth flow vulnerabilities:
    - OIDC discovery configuration audits.
    - Missing 'state' parameter (OAuth CSRF).
    - Permissive 'redirect_uri' validation bypasses.
    - Insecure deprecated implicit flow (response_type=token).
    """
    findings: list[WebFinding] = []
    parsed = urlparse(target_url)

    # 1. Audit OIDC discovery at the host root
    base_host_url = f"{parsed.scheme}://{parsed.netloc}"
    oidc_findings = await audit_oidc_discovery(client, base_host_url)
    findings.extend(oidc_findings)

    # 2. Determine if target_url itself is an OAuth authorization endpoint or provides OAuth query parameters
    query_params = parse_qs(parsed.query)
    flat_query = {k: v[0] for k, v in query_params.items() if v}
    if params:
        flat_query.update(params)

    is_oauth_auth_endpoint = any(
        k in flat_query for k in ("client_id", "response_type", "redirect_uri")
    ) or any(parsed.path.rstrip("/").endswith(p) for p in COMMON_AUTH_PATHS)

    auth_url = target_url
    if not is_oauth_auth_endpoint:
        # Probe common authorization endpoints on the target host
        for path in COMMON_AUTH_PATHS:
            candidate = f"{base_host_url}{path}"
            try:
                probe_resp = await client.get(candidate, timeout=3.0)
                if probe_resp.status_code in (200, 302, 400):
                    text_lower = probe_resp.text.lower()
                    if (
                        "oauth" in text_lower
                        or "client_id" in text_lower
                        or "unauthorized_client" in text_lower
                        or "invalid_request" in text_lower
                    ):
                        auth_url = candidate
                        is_oauth_auth_endpoint = True
                        break
            except httpx.RequestError:
                continue

    if not is_oauth_auth_endpoint:
        return findings

    # Use existing client_id or benign synthetic identifier for probes
    client_id = flat_query.get("client_id", "netspecter_audit_client")
    redirect_uri = flat_query.get("redirect_uri", f"{base_host_url}/callback")

    # 3. Test for Missing 'state' Parameter (OAuth CSRF & Session Fixation)
    no_state_params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": flat_query.get("scope", "openid profile email"),
    }
    no_state_url = f"{auth_url.split('?')[0]}?{urlencode(no_state_params)}"

    try:
        no_state_resp = await client.get(no_state_url, timeout=4.0)
        # If the server redirects without rejecting missing state, or renders an active login/consent screen
        if no_state_resp.status_code in (200, 302):
            location = no_state_resp.headers.get("location", "")
            resp_body_lower = no_state_resp.text.lower()
            # If server redirected to callback or returned consent page without an error regarding 'state'
            state_error = "state" in resp_body_lower and (
                "required" in resp_body_lower
                or "missing" in resp_body_lower
                or "invalid" in resp_body_lower
            )
            if not state_error and ("code=" in location or no_state_resp.status_code == 200):
                findings.append(
                    WebFinding(
                        title="OAuth 2.0 Missing 'state' Parameter (CSRF / Session Fixation)",
                        severity=RiskSeverity.HIGH,
                        category="Authentication",
                        cwe_id="CWE-352",
                        owasp_tag="A01:2021-Broken Access Control",
                        endpoint=auth_url,
                        parameter="state",
                        description=(
                            f"The OAuth 2.0 authorization endpoint at '{auth_url}' processed an authorization request without "
                            "requiring a cryptographically random 'state' parameter. This exposes users to OAuth CSRF attacks, "
                            "where an attacker forces a victim's browser to complete authorization using the attacker's authorization "
                            "code, fixating the victim's session to the attacker's account."
                        ),
                        evidence=(
                            f"Request: GET {no_state_url}\n"
                            f"Response Status: {no_state_resp.status_code}\n"
                            f"Location Header: {location or 'N/A'}"
                        ),
                        remediation=(
                            "1. Mandate a high-entropy, cryptographically secure 'state' parameter in all authorization requests.\n"
                            "2. Bind the state parameter to the user's session cookie.\n"
                            "3. Reject any authorization response where the returned state does not match the session-stored state."
                        ),
                    )
                )
    except httpx.RequestError as exc:
        logger.debug("OAuth state parameter probe error: %s", exc)

    # 4. Test for Insecure Implicit Flow (response_type=token)
    implicit_params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "token",
        "scope": flat_query.get("scope", "openid profile email"),
        "state": "nspec_audit_state_tok",
    }
    implicit_url = f"{auth_url.split('?')[0]}?{urlencode(implicit_params)}"

    try:
        implicit_resp = await client.get(implicit_url, timeout=4.0)
        loc = implicit_resp.headers.get("location", "")
        # If server issues redirect or displays consent without rejecting response_type=token
        if implicit_resp.status_code == 302 and "access_token" in loc:
            findings.append(
                WebFinding(
                    title="Insecure OAuth 2.0 Implicit Flow Permitted (Token in URL Fragment)",
                    severity=RiskSeverity.MEDIUM,
                    category="Authentication",
                    cwe_id="CWE-200",
                    owasp_tag="A07:2021-Identification and Authentication Failures",
                    endpoint=auth_url,
                    parameter="response_type",
                    description=(
                        f"The OAuth authorization endpoint at '{auth_url}' permits the deprecated Implicit Grant flow ('response_type=token'). "
                        "Access tokens returned via URL fragments are susceptible to leakage through browser history, HTTP Referer headers, "
                        "and client-side script execution."
                    ),
                    evidence=f"GET {implicit_url} -> 302 Redirect with Location containing access_token.",
                    remediation="Disable the Implicit Flow (response_type=token). Migrate all clients to Authorization Code Flow with PKCE (RFC 7636).",
                )
            )
    except httpx.RequestError as exc:
        logger.debug("OAuth implicit flow probe error: %s", exc)

    # 5. Test Permissive 'redirect_uri' Validation Bypass Probes
    attacker_domain = "attacker-domain.corp"
    bypass_redirect_probes = [
        # Subdomain suffix / regex unanchored
        f"{base_host_url}.{attacker_domain}/callback",
        # Parameter pollution / path traversal
        f"{redirect_uri}/../../{attacker_domain}",
        # Open redirect parameter append
        f"{redirect_uri}?next=https://{attacker_domain}",
    ]

    for test_redirect in bypass_redirect_probes:
        test_params = {
            "client_id": client_id,
            "redirect_uri": test_redirect,
            "response_type": "code",
            "state": "nspec_redirect_test",
        }
        test_url = f"{auth_url.split('?')[0]}?{urlencode(test_params)}"
        try:
            r_resp = await client.get(test_url, timeout=4.0)
            r_loc = r_resp.headers.get("location", "")
            # If server accepted redirect_uri and redirected to the untrusted domain
            if r_resp.status_code in (301, 302, 307, 308) and attacker_domain in r_loc:
                findings.append(
                    WebFinding(
                        title="OAuth 2.0 Arbitrary 'redirect_uri' Validation Bypass (Authorization Code Leakage)",
                        severity=RiskSeverity.HIGH,
                        category="Authentication",
                        cwe_id="CWE-601",
                        owasp_tag="A01:2021-Broken Access Control",
                        endpoint=auth_url,
                        parameter="redirect_uri",
                        description=(
                            f"The OAuth authorization server at '{auth_url}' accepted an untrusted redirect_uri ('{test_redirect}') "
                            f"and redirected the authorization response to '{r_loc}'. An attacker can craft malicious authorization links "
                            "that automatically leak victim authorization codes and access tokens to an attacker-controlled server."
                        ),
                        evidence=(
                            f"Tested redirect_uri: {test_redirect}\n"
                            f"Response Status: {r_resp.status_code}\n"
                            f"Redirected To: {r_loc}"
                        ),
                        remediation=(
                            "1. Implement strict exact-string whitelist matching for all registered client redirect_uris.\n"
                            "2. Disallow wildcards, unanchored regular expressions, or dynamic path appends in redirect_uri validation.\n"
                            "3. Reject any authorization request where the redirect_uri does not strictly match a pre-registered URI."
                        ),
                    )
                )
                break
        except httpx.RequestError as exc:
            logger.debug("OAuth redirect_uri probe error: %s", exc)

    return findings
