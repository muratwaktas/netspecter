"""
Comprehensive Unit Tests for NetSpecter OAuth 2.0 & OpenID Connect (OIDC) Security Auditor.
Validates OpenID discovery audits, OAuth CSRF (missing state), permissive redirect_uri bypass,
deprecated implicit flow detection, Chain 17 correlation, and executive report dossiers.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from netspecter.core.models import NetSpecterReport, RiskSeverity, WebFinding
from netspecter.exploit.chaining import VulnerabilityChainingEngine
from netspecter.reporting.executive import generate_executive_report
from netspecter.web.oauth_audit import audit_oauth_endpoint, audit_oidc_discovery


@pytest.mark.asyncio
async def test_audit_oidc_discovery_none_algorithm_detected():
    """Identifies when an OIDC discovery endpoint advertises the insecure 'none' signing algorithm."""
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    def side_effect(url, **kwargs):
        resp = MagicMock(spec=httpx.Response)
        if ".well-known/openid-configuration" in url:
            resp.status_code = 200
            resp.headers = {"content-type": "application/json"}
            resp.json.return_value = {
                "issuer": "https://auth.target.corp",
                "authorization_endpoint": "https://auth.target.corp/oauth/authorize",
                "id_token_signing_alg_values_supported": ["RS256", "none"],
                "code_challenge_methods_supported": ["S256"],
            }
        else:
            resp.status_code = 404
        return resp

    mock_client.get = AsyncMock(side_effect=side_effect)

    findings = await audit_oidc_discovery(mock_client, "https://auth.target.corp")

    none_alg_findings = [f for f in findings if "none" in f.title.lower()]
    assert len(none_alg_findings) == 1
    f = none_alg_findings[0]
    assert f.severity == RiskSeverity.CRITICAL
    assert f.cwe_id == "CWE-327"
    assert "id_token_signing_alg_values_supported" in str(f.evidence)


@pytest.mark.asyncio
async def test_audit_oidc_discovery_missing_pkce():
    """Identifies when an OIDC provider omits PKCE (RFC 7636) support."""
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    def side_effect(url, **kwargs):
        resp = MagicMock(spec=httpx.Response)
        if ".well-known/openid-configuration" in url:
            resp.status_code = 200
            resp.headers = {"content-type": "application/json"}
            resp.json.return_value = {
                "issuer": "https://auth.target.corp",
                "authorization_endpoint": "https://auth.target.corp/oauth/authorize",
                "id_token_signing_alg_values_supported": ["RS256"],
                "code_challenge_methods_supported": [],
            }
        else:
            resp.status_code = 404
        return resp

    mock_client.get = AsyncMock(side_effect=side_effect)

    findings = await audit_oidc_discovery(mock_client, "https://auth.target.corp")

    pkce_findings = [f for f in findings if "pkce" in f.title.lower()]
    assert len(pkce_findings) == 1
    assert pkce_findings[0].severity == RiskSeverity.MEDIUM
    assert pkce_findings[0].cwe_id == "CWE-287"


@pytest.mark.asyncio
async def test_audit_oauth_endpoint_missing_state_csrf():
    """Server returns authorization code or consent without requiring a 'state' parameter."""
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    def side_effect(url, **kwargs):
        resp = MagicMock(spec=httpx.Response)
        if "openid-configuration" in url:
            resp.status_code = 404
        elif "response_type=code" in url and "state=" not in url:
            # Missing state request: redirects with authorization code
            resp.status_code = 302
            resp.headers = {"location": "https://target.corp/callback?code=sec_auth_code_99"}
            resp.text = "Redirecting..."
        else:
            resp.status_code = 400
            resp.headers = {}
            resp.text = '{"error": "invalid_request"}'
        return resp

    mock_client.get = AsyncMock(side_effect=side_effect)

    findings = await audit_oauth_endpoint(
        client=mock_client,
        target_url="https://target.corp/oauth/authorize?client_id=web_app",
    )

    state_findings = [
        f for f in findings if "state" in f.title.lower() or "csrf" in f.title.lower()
    ]
    assert len(state_findings) == 1
    f = state_findings[0]
    assert f.severity == RiskSeverity.HIGH
    assert f.cwe_id == "CWE-352"
    assert f.parameter == "state"
    assert "https://target.corp/oauth/authorize" in f.endpoint


@pytest.mark.asyncio
async def test_audit_oauth_endpoint_redirect_uri_bypass():
    """Server accepts an unanchored attacker-controlled redirect_uri and redirects."""
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    def side_effect(url, **kwargs):
        resp = MagicMock(spec=httpx.Response)
        if "openid-configuration" in url:
            resp.status_code = 404
        elif "attacker-domain.corp" in url:
            # Accepts untrusted redirect_uri
            resp.status_code = 302
            resp.headers = {
                "location": "https://target.corp.attacker-domain.corp/callback?code=spl_code"
            }
            resp.text = "Redirecting..."
        elif "state=" not in url:
            # Rejects missing state properly
            resp.status_code = 400
            resp.headers = {}
            resp.text = '{"error": "state_required", "message": "state parameter is missing"}'
        else:
            resp.status_code = 400
            resp.headers = {}
            resp.text = '{"error": "invalid_request"}'
        return resp

    mock_client.get = AsyncMock(side_effect=side_effect)

    findings = await audit_oauth_endpoint(
        client=mock_client,
        target_url="https://target.corp/oauth/authorize?client_id=web_app&redirect_uri=https://target.corp/callback",
    )

    redirect_findings = [f for f in findings if "redirect_uri" in f.title.lower()]
    assert len(redirect_findings) == 1
    f = redirect_findings[0]
    assert f.severity == RiskSeverity.HIGH
    assert f.cwe_id == "CWE-601"
    assert f.parameter == "redirect_uri"
    assert "attacker-domain.corp" in str(f.evidence)


def test_oauth_chain_17_correlation():
    """Validates that an OAuth finding correlates into Exploit Chain 17."""
    oauth_finding = WebFinding(
        id="f-oauth-test",
        title="OAuth 2.0 Arbitrary 'redirect_uri' Validation Bypass (Authorization Code Leakage)",
        severity=RiskSeverity.HIGH,
        category="Authentication",
        cwe_id="CWE-601",
        endpoint="https://target.corp/oauth/authorize",
        parameter="redirect_uri",
        description="Unvalidated redirect_uri allows code theft.",
    )

    chains = VulnerabilityChainingEngine.correlate_findings([oauth_finding])
    chain_17_list = [
        c for c in chains if "oauth" in c.chain_id or "Single-Sign-On Account Takeover" in c.title
    ]

    assert len(chain_17_list) == 1
    chain = chain_17_list[0]
    assert chain.combined_cvss == 9.6
    assert chain.severity == RiskSeverity.CRITICAL
    assert len(chain.chain_steps) == 2
    assert "CWE-601" in chain.chain_steps[0].technique
    assert "Steal Application Access Token" in chain.chain_steps[1].technique


def test_oauth_executive_report_dossier():
    """Validates executive report generation with reproduction and strict redirect_uri whitelist snippet."""
    f = WebFinding(
        id="f-oauth-dossier",
        title="OAuth 2.0 Arbitrary 'redirect_uri' Validation Bypass (Authorization Code Leakage)",
        severity=RiskSeverity.HIGH,
        category="Authentication",
        cwe_id="CWE-601",
        endpoint="https://target.corp/oauth/authorize",
        parameter="redirect_uri",
    )

    rep = NetSpecterReport(target="target.corp")
    rep.all_findings = [f]
    html = generate_executive_report(rep)

    assert "OAuth 2.0" in html
    assert "CWE-601" in html
    assert "REGISTERED_REDIRECT_URIS" in html
    assert "validate_oauth_request" in html
