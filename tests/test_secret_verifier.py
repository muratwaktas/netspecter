"""
Unit tests for NetSpecter Active Secret & Credential Verifier Subsystem (netspecter.secrets.verifier).
Tests model serializations, GitHub, GitLab, Slack, Stripe, OpenAI, Anthropic, HuggingFace,
AWS SigV4 caller identity, account ID decoding, database probes, registry dispatch, and CLI flags.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from typer.testing import CliRunner

from netspecter.cli.main import app
from netspecter.core.models import RiskSeverity
from netspecter.secrets.engine import AsyncSecretScanner
from netspecter.secrets.models import SecretCategory, SecretFinding
from netspecter.secrets.verifier.models import VerificationResult, VerificationStatus
from netspecter.secrets.verifier.providers.ai_providers import (
    AnthropicVerifier,
    HuggingFaceVerifier,
    OpenAIVerifier,
)
from netspecter.secrets.verifier.providers.aws import (
    AWSSecretVerifier,
    decode_aws_account_id,
    generate_sigv4_sts_headers,
)
from netspecter.secrets.verifier.providers.database import DatabaseURISecretVerifier
from netspecter.secrets.verifier.providers.github import GitHubSecretVerifier
from netspecter.secrets.verifier.providers.gitlab import GitLabSecretVerifier
from netspecter.secrets.verifier.providers.slack import SlackSecretVerifier
from netspecter.secrets.verifier.providers.stripe import StripeSecretVerifier
from netspecter.secrets.verifier.registry import (
    get_default_registry,
)

runner = CliRunner()


# ==============================================================================
# 1. MODELS & BASE CLASS TESTS
# ==============================================================================


def test_verification_status_badges_and_colors() -> None:
    """Verify badge representations and colors across all verification statuses."""
    assert "VALID" in VerificationStatus.VALID.badge
    assert VerificationStatus.VALID.color == "bold green"
    assert "INVALID" in VerificationStatus.INVALID.badge
    assert "REVOKED" in VerificationStatus.REVOKED.badge
    assert "RATE LIMITED" in VerificationStatus.RATE_LIMITED.badge


def test_verification_result_summary() -> None:
    """Verify VerificationResult summary string formatting and is_valid flag."""
    res = VerificationResult(
        status=VerificationStatus.VALID,
        provider="GitHub",
        account_id="12345",
        identity="octocat (User)",
        scopes=["repo", "workflow"],
        organization="Pro",
        response_time_ms=45.2,
    )
    assert res.is_valid is True
    summary = res.summary_line()
    assert "[VALID] GitHub" in summary
    assert "Identity: octocat (User)" in summary
    assert "Scopes: [repo, workflow]" in summary
    assert "45.2ms" in summary


def test_secret_finding_live_valid_elevation() -> None:
    """Verify SecretFinding properly escalates to CRITICAL when live verification succeeds."""
    finding = SecretFinding(
        rule_name="GitHub Personal Access Token (Classic)",
        category=SecretCategory.VCS_TOKEN,
        severity=RiskSeverity.HIGH,
        source_url="https://example.com/app.js",
        raw_secret="ghp_1234567890abcdefghijklmnopqrstuv1234",
        masked_secret="ghp_****************************1234",
    )
    assert finding.is_live_valid is False

    finding.is_verified = True
    finding.verification_status = VerificationStatus.VALID
    finding.verification_details = VerificationResult(
        status=VerificationStatus.VALID,
        provider="GitHub",
        identity="octocat",
        scopes=["repo"],
    )
    assert finding.is_live_valid is True

    web_f = finding.to_web_finding()
    assert "[VERIFIED LIVE]" in web_f.title
    assert web_f.severity == RiskSeverity.CRITICAL
    assert web_f.evidence is not None and "Live Verification:" in web_f.evidence


# ==============================================================================
# 2. GITHUB VERIFIER TESTS
# ==============================================================================


@pytest.mark.asyncio
async def test_github_verifier_valid_token() -> None:
    """Test GitHub verifier successfully validating an active personal access token."""

    def handler(request: httpx.Request) -> httpx.Response:
        assert "api.github.com/user" in str(request.url)
        headers = {
            "x-oauth-scopes": "repo, workflow, admin:org",
            "x-ratelimit-remaining": "4999",
        }
        data = {
            "login": "security-engineer",
            "id": 98765432,
            "email": "sec@example.com",
            "type": "User",
            "site_admin": False,
            "plan": {"name": "enterprise"},
        }
        return httpx.Response(200, json=data, headers=headers)

    transport = httpx.MockTransport(handler)
    client = httpx.AsyncClient(transport=transport)

    verifier = GitHubSecretVerifier()
    res = await verifier.verify("ghp_1234567890abcdefghijklmnopqrstuv1234", client=client)

    assert res.status == VerificationStatus.VALID
    assert res.identity == "security-engineer (User)"
    assert res.account_id == "98765432"
    assert "repo" in res.scopes
    assert "workflow" in res.scopes
    assert res.organization == "enterprise"


@pytest.mark.asyncio
async def test_github_verifier_invalid_and_rate_limited() -> None:
    """Test GitHub verifier handling 401 Bad Credentials and 403 Rate Limits."""

    # 401 Invalid
    def handler_invalid(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"message": "Bad credentials"})

    verifier = GitHubSecretVerifier()
    res_inv = await verifier.verify(
        "ghp_deadbeefdeadbeefdeadbeefdeadbeefdead",
        client=httpx.AsyncClient(transport=httpx.MockTransport(handler_invalid)),
    )
    assert res_inv.status == VerificationStatus.INVALID

    # 403 Rate limited
    def handler_rate(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, headers={"x-ratelimit-remaining": "0"})

    res_rate = await verifier.verify(
        "ghp_deadbeefdeadbeefdeadbeefdeadbeefdead",
        client=httpx.AsyncClient(transport=httpx.MockTransport(handler_rate)),
    )
    assert res_rate.status == VerificationStatus.RATE_LIMITED


# ==============================================================================
# 3. GITLAB VERIFIER TESTS
# ==============================================================================


@pytest.mark.asyncio
async def test_gitlab_verifier_valid_and_unauthorized() -> None:
    """Test GitLab PAT verification."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("PRIVATE-TOKEN") == "glpat-valid1234567890abcdef":
            return httpx.Response(
                200,
                json={"username": "devops_lead", "id": 4321, "is_admin": True, "state": "active"},
            )
        return httpx.Response(401)

    verifier = GitLabSecretVerifier()
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    res_ok = await verifier.verify("glpat-valid1234567890abcdef", client=client)
    assert res_ok.status == VerificationStatus.VALID
    assert "devops_lead" in (res_ok.identity or "")
    assert "admin_mode" in res_ok.scopes

    res_bad = await verifier.verify("glpat-invalid1234567890abcdef", client=client)
    assert res_bad.status == VerificationStatus.INVALID


# ==============================================================================
# 4. SLACK VERIFIER TESTS
# ==============================================================================


@pytest.mark.asyncio
async def test_slack_verifier_token_and_webhook() -> None:
    """Test Slack bot token auth.test and non-destructive webhook canary."""

    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if "auth.test" in url_str:
            auth = request.headers.get("Authorization", "")
            if "valid_bot" in auth:
                return httpx.Response(
                    200,
                    json={
                        "ok": True,
                        "user": "incident_bot",
                        "team": "Security Corp",
                        "team_id": "T12345678",
                        "user_id": "U12345678",
                        "bot_id": "B12345678",
                    },
                    headers={"x-oauth-scopes": "chat:write, channels:read"},
                )
            return httpx.Response(200, json={"ok": False, "error": "token_revoked"})
        elif "hooks.slack.com" in url_str:
            if "valid_hook" in url_str:
                return httpx.Response(400, text="no_text")
            return httpx.Response(404, text="invalid_token")
        return httpx.Response(404)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    verifier = SlackSecretVerifier()

    # Valid bot token
    res_token = await verifier.verify("xoxb-valid_bot-123456789012-abcdef", client=client)
    assert res_token.status == VerificationStatus.VALID
    assert "incident_bot" in (res_token.identity or "")
    assert "chat:write" in res_token.scopes

    # Revoked bot token
    res_revoked = await verifier.verify("xoxb-revoked_token-123456789012-abcdef", client=client)
    assert res_revoked.status == VerificationStatus.REVOKED

    # Valid incoming webhook
    res_hook = await verifier.verify(
        "https://hooks.slack.com/services/T12345/B12345/valid_hook", client=client
    )
    assert res_hook.status == VerificationStatus.VALID
    assert "incoming-webhook" in res_hook.scopes

    # Dead incoming webhook
    res_dead_hook = await verifier.verify(
        "https://hooks.slack.com/services/T12345/B12345/dead_hook", client=client
    )
    assert res_dead_hook.status == VerificationStatus.REVOKED


# ==============================================================================
# 5. STRIPE VERIFIER TESTS
# ==============================================================================


@pytest.mark.asyncio
async def test_stripe_verifier() -> None:
    """Test Stripe live secret and restricted key verification."""

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization", "")
        if "sk_live_valid" in auth:
            return httpx.Response(
                200,
                json={"livemode": True, "available": [{"currency": "usd"}, {"currency": "eur"}]},
            )
        elif "rk_live_restricted" in auth:
            return httpx.Response(
                403,
                json={
                    "error": {
                        "code": "permission_denied",
                        "message": "Key does not have balance permission",
                    }
                },
            )
        return httpx.Response(
            401, json={"error": {"code": "invalid_api_key", "message": "Invalid API Key"}}
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    verifier = StripeSecretVerifier()

    # Live secret key
    res_live = await verifier.verify("sk_live_valid_1234567890abcdef", client=client)
    assert res_live.status == VerificationStatus.VALID
    assert "USD" in (res_live.identity or "")

    # Restricted key with restricted permissions
    res_restr = await verifier.verify("rk_live_restricted_1234567890abcdef", client=client)
    assert res_restr.status == VerificationStatus.VALID
    assert "restricted_permission" in res_restr.scopes

    # Invalid key
    res_bad = await verifier.verify("sk_live_bad_1234567890abcdef", client=client)
    assert res_bad.status == VerificationStatus.INVALID


# ==============================================================================
# 6. AI PROVIDERS TESTS (OpenAI, Anthropic, HuggingFace)
# ==============================================================================


@pytest.mark.asyncio
async def test_openai_verifier() -> None:
    """Test OpenAI API key verification including quota exhaustion detection."""

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization", "")
        if "sk-valid" in auth:
            return httpx.Response(
                200,
                json={"data": [{"id": "gpt-4o"}, {"id": "gpt-4-turbo"}]},
                headers={"openai-organization": "org-corp123"},
            )
        elif "sk-exhausted" in auth:
            return httpx.Response(
                429,
                json={"error": {"code": "insufficient_quota", "message": "Quota exceeded"}},
            )
        return httpx.Response(
            401, json={"error": {"code": "invalid_api_key", "message": "Invalid key"}}
        )

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    verifier = OpenAIVerifier()

    res_ok = await verifier.verify("sk-valid1234567890abcdef1234567890", client=client)
    assert res_ok.status == VerificationStatus.VALID
    assert res_ok.organization == "org-corp123"
    assert "2 models" in (res_ok.identity or "")

    res_quota = await verifier.verify("sk-exhausted1234567890abcdef1234567890", client=client)
    assert res_quota.status == VerificationStatus.VALID
    assert "quota_exhausted" in res_quota.scopes

    res_bad = await verifier.verify("sk-invalid1234567890abcdef1234567890", client=client)
    assert res_bad.status == VerificationStatus.INVALID


@pytest.mark.asyncio
async def test_anthropic_and_huggingface_verifiers() -> None:
    """Test Anthropic Claude and HuggingFace API token verifiers."""

    # Anthropic
    def ant_handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("x-api-key") == "sk-ant-validkey1234567890abcdef":
            return httpx.Response(200, json={"models": []})
        return httpx.Response(401)

    ant_verifier = AnthropicVerifier()
    res_ant = await ant_verifier.verify(
        "sk-ant-validkey1234567890abcdef",
        client=httpx.AsyncClient(transport=httpx.MockTransport(ant_handler)),
    )
    assert res_ant.status == VerificationStatus.VALID

    # HuggingFace
    def hf_handler(request: httpx.Request) -> httpx.Response:
        if "hf_valid" in request.headers.get("Authorization", ""):
            return httpx.Response(
                200,
                json={
                    "name": "data_scientist",
                    "type": "user",
                    "orgs": [{"name": "AI-Lab"}],
                    "auth": {"accessToken": {"role": "write"}},
                },
            )
        return httpx.Response(401)

    hf_verifier = HuggingFaceVerifier()
    res_hf = await hf_verifier.verify(
        "hf_valid1234567890abcdef",
        client=httpx.AsyncClient(transport=httpx.MockTransport(hf_handler)),
    )
    assert res_hf.status == VerificationStatus.VALID
    assert "data_scientist" in (res_hf.identity or "")
    assert res_hf.organization == "AI-Lab"
    assert "write" in res_hf.scopes


# ==============================================================================
# 7. AWS CREDENTIALS & SIGV4 TESTS
# ==============================================================================


def test_decode_aws_account_id() -> None:
    """Test extracting the 12-digit AWS Account ID from an AKIA key."""
    acc_id = decode_aws_account_id("AKIAIOSFODNN7EXAMPLE")
    assert acc_id is not None
    assert len(acc_id) == 12
    assert acc_id.isdigit()

    # Invalid length or non-AKIA
    assert decode_aws_account_id("INVALIDKEY") is None
    assert decode_aws_account_id("AKIA123") is None


def test_generate_sigv4_headers() -> None:
    """Test generation of AWS SigV4 signed headers for STS GetCallerIdentity."""
    headers = generate_sigv4_sts_headers(
        "AKIA3F4H5J6K7L8M9N0P", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    )
    assert "Authorization" in headers
    assert "AWS4-HMAC-SHA256" in headers["Authorization"]
    assert "Credential=AKIA3F4H5J6K7L8M9N0P" in headers["Authorization"]
    assert "X-Amz-Date" in headers


@pytest.mark.asyncio
async def test_aws_verifier_full_sts_and_standalone() -> None:
    """Test AWS verifier with full STS pair, revoked key, and standalone AKIA."""
    xml_success = """<?xml version="1.0" ?>
    <GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
        <GetCallerIdentityResult>
            <Arn>arn:aws:iam::123456789012:user/devops-admin</Arn>
            <UserId>AIDA3F4H5J6K7L8M9N0P</UserId>
            <Account>123456789012</Account>
        </GetCallerIdentityResult>
        <ResponseMetadata>
            <RequestId>abcdef12-3456-7890-abcd-ef1234567890</RequestId>
        </ResponseMetadata>
    </GetCallerIdentityResponse>
    """

    xml_revoked = """<?xml version="1.0" ?>
    <ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
        <Error>
            <Type>Sender</Type>
            <Code>InvalidClientTokenId</Code>
            <Message>The security token included in the request is invalid.</Message>
        </Error>
    </ErrorResponse>
    """

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization", "")
        if "AKIA_VALID" in auth:
            return httpx.Response(200, text=xml_success)
        return httpx.Response(403, text=xml_revoked)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    verifier = AWSSecretVerifier()

    # Case 1: Paired keys with valid STS
    res_valid = await verifier.verify(
        "AKIA_VALID_12345678",
        context={"secret_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
        client=client,
    )
    assert res_valid.status == VerificationStatus.VALID
    assert res_valid.account_id == "123456789012"
    assert "devops-admin" in (res_valid.identity or "")

    # Case 2: Revoked STS key
    res_rev = await verifier.verify(
        "AKIA_REVOKED_123456",
        context={"secret_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
        client=client,
    )
    assert res_rev.status == VerificationStatus.REVOKED

    # Case 3: Standalone AKIA key without secret key
    res_standalone = await verifier.verify("AKIAIOSFODNN7EXAMPLE")
    assert res_standalone.status == VerificationStatus.UNVERIFIABLE
    assert res_standalone.account_id is not None
    assert "Secret Key required" in (res_standalone.error_message or "")


# ==============================================================================
# 8. DATABASE URI VERIFIER TESTS
# ==============================================================================


@pytest.mark.asyncio
async def test_database_uri_verifier_reachability() -> None:
    """Test database connection string parser and socket probe."""
    verifier = DatabaseURISecretVerifier()

    # Mock open_connection for a PostgreSQL URI
    mock_writer = AsyncMock()
    mock_writer.close = MagicMock()
    mock_writer.wait_closed = AsyncMock()

    with patch("asyncio.open_connection", return_value=(AsyncMock(), mock_writer)):
        res = await verifier.verify(
            "postgres://app_user:secretPass123@db.prod.internal:5432/orders_db"
        )
        assert res.status == VerificationStatus.VALID
        assert res.provider == "POSTGRES"
        assert "app_user@db.prod.internal:5432/orders_db" in (res.identity or "")
        assert "tcp_reachable" in res.scopes


# ==============================================================================
# 9. REGISTRY & BATCH VERIFICATION TESTS
# ==============================================================================


@pytest.mark.asyncio
async def test_verifier_registry_batch() -> None:
    """Test registry dispatch and batch verification of mixed findings."""

    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if "api.github.com" in url_str:
            return httpx.Response(
                200,
                json={"login": "org-admin", "id": 112233, "type": "User"},
                headers={"x-oauth-scopes": "admin:org"},
            )
        elif "api.stripe.com" in url_str:
            return httpx.Response(
                401, json={"error": {"code": "invalid_api_key", "message": "Dead key"}}
            )
        return httpx.Response(404)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    registry = get_default_registry()

    findings = [
        SecretFinding(
            rule_name="GitHub Personal Access Token (Classic)",
            category=SecretCategory.VCS_TOKEN,
            severity=RiskSeverity.HIGH,
            source_url="https://example.com/client.js",
            raw_secret="ghp_1234567890abcdefghijklmnopqrstuv1234",
            masked_secret="ghp_****************************1234",
        ),
        SecretFinding(
            rule_name="Stripe Live Secret Key",
            category=SecretCategory.PAYMENT_SAAS,
            severity=RiskSeverity.CRITICAL,
            source_url="https://example.com/api.js",
            raw_secret="sk_live_1234567890abcdefghijklmn",
            masked_secret="sk_live_********************klmn",
        ),
    ]

    results = await registry.verify_findings_batch(findings, concurrency=2, client=client)

    assert len(results) == 2
    # First finding verified VALID and escalated to CRITICAL
    f_github = results[0]
    assert f_github.is_live_valid is True
    assert f_github.severity == RiskSeverity.CRITICAL
    assert f_github.verification_status == VerificationStatus.VALID
    assert "admin:org" in f_github.description

    # Second finding verified INVALID
    f_stripe = results[1]
    assert f_stripe.is_live_valid is False
    assert f_stripe.verification_status == VerificationStatus.INVALID


# ==============================================================================
# 10. ENGINE & CLI INTEGRATION TESTS
# ==============================================================================


@pytest.mark.asyncio
async def test_async_secret_scanner_with_verify(tmp_path: Path) -> None:
    """Test AsyncSecretScanner running end-to-end with verify=True."""
    sample_file = tmp_path / "app.env"
    sample_file.write_text(
        "GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuv1234\n",
        encoding="utf-8",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"login": "qa-runner", "id": 55555, "type": "User"},
            headers={"x-oauth-scopes": "repo"},
        )

    transport = httpx.MockTransport(handler)

    scanner = AsyncSecretScanner(
        target=str(sample_file),
        verify=True,
        transport=transport,
    )
    report = await scanner.run()

    assert report.total_findings == 1
    f = report.findings[0]
    assert f.is_live_valid is True
    assert f.verification_status == VerificationStatus.VALID
    assert f.verification_details is not None
    assert f.verification_details.identity == "qa-runner (User)"


def test_cli_secret_scan_with_verify_flag(tmp_path: Path) -> None:
    """Test running netspecter secret scan and secret hunt with --verify CLI option."""
    sample_file = tmp_path / "env.js"
    sample_file.write_text(
        "const key = 'ghp_1234567890abcdefghijklmnopqrstuv1234';\n",
        encoding="utf-8",
    )

    result_scan = runner.invoke(app, ["secret", "scan", str(sample_file), "--verify"])
    assert result_scan.exit_code == 0
    assert "Exposed Secrets & Credentials" in result_scan.stdout
    assert "Live Verification" in result_scan.stdout

    result_hunt = runner.invoke(app, ["secret", "hunt", str(sample_file), "--verify"])
    assert result_hunt.exit_code == 0
    assert "Exposed Secrets & Credentials" in result_hunt.stdout
