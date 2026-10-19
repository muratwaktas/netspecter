"""
Targeted verification tests for NetSpecter MITM Proxy Engine and Template DSL v2.
Tests dynamic certificate authority, tamper rules, safe DSL evaluator, and multi-step template execution.
"""

import asyncio
from pathlib import Path

import httpx
import pytest

from netspecter.proxy.ca import CertificateAuthority
from netspecter.proxy.models import (
    InterceptDecision,
    ProxyRequest,
    ProxyResponse,
    TamperAction,
    TamperPhase,
    TamperRule,
)
from netspecter.proxy.tamper import TamperEngine
from netspecter.templates.models import (
    Extractor,
    ExtractorType,
    HttpRequestStep,
    Matcher,
    MatcherPart,
    MatcherType,
    RiskSeverity,
    SecurityTemplate,
    TemplateInfo,
)
from netspecter.templates.runner import SafeDslEvaluator, TemplateEngine


def test_certificate_authority_generation(tmp_path: Path) -> None:
    """Verifies Root CA generation and dynamic leaf certificate issuance with SAN."""
    ca = CertificateAuthority(ca_dir=tmp_path)

    assert ca.ca_cert is not None
    assert "-----BEGIN CERTIFICATE-----" in ca.ca_cert_pem
    assert "NetSpecter Root CA" in ca.ca_cert.subject.rfc4514_string()
    assert ca.ca_cert_path.exists()
    assert ca.ca_key_path.exists()

    # Dynamic leaf cert generation for intercepted target
    leaf_cert, leaf_key = ca.generate_leaf_cert("api.target.corp")
    assert leaf_cert is not None
    assert leaf_key is not None

    # Cached SSLContext creation
    ctx1 = ca.get_ssl_context("api.target.corp")
    ctx2 = ca.get_ssl_context("api.target.corp")
    assert ctx1 is ctx2  # Cached in memory


def test_tamper_engine_rules() -> None:
    """Verifies header injection, removal, and body regex replacement."""
    tamper = TamperEngine()

    # Rule 1: Inject header
    tamper.add_rule(
        TamperRule(
            name="Inject Watermark",
            phase=TamperPhase.REQUEST,
            action=TamperAction.INJECT_HEADER,
            header_name="X-Audit-Tool",
            header_value="NetSpecter",
        )
    )

    # Rule 2: Remove header
    tamper.add_rule(
        TamperRule(
            name="Strip CSP",
            phase=TamperPhase.RESPONSE,
            action=TamperAction.REMOVE_HEADER,
            header_name="Content-Security-Policy",
        )
    )

    # Rule 3: Regex replace body
    tamper.add_rule(
        TamperRule(
            name="Mask Secret",
            phase=TamperPhase.RESPONSE,
            action=TamperAction.REGEX_REPLACE,
            search_pattern=r"sk_live_[a-zA-Z0-9]+",
            replace_value="[REDACTED_BY_NETSPECTER]",
        )
    )

    # Test request tampering
    req = ProxyRequest(
        url="http://target.corp/api",
        host="target.corp",
        headers={"User-Agent": "Curl"},
    )
    mod_req, dropped = tamper.apply_request_rules(req)
    assert not dropped
    assert mod_req.is_modified is True
    assert mod_req.headers["X-Audit-Tool"] == "NetSpecter"

    # Test response tampering
    resp = ProxyResponse(
        request_id=req.id,
        status_code=200,
        headers={"Content-Security-Policy": "default-src 'self'", "Content-Type": "text/plain"},
        body=b"Customer key is sk_live_99482abc1234",
    )
    mod_resp, r_dropped = tamper.apply_response_rules(resp)
    assert not r_dropped
    assert mod_resp.is_modified is True
    assert "Content-Security-Policy" not in mod_resp.headers
    assert b"[REDACTED_BY_NETSPECTER]" in mod_resp.body


@pytest.mark.asyncio
async def test_tamper_manual_interception() -> None:
    """Verifies manual intercept queue pauses and resolves flows."""
    tamper = TamperEngine()
    tamper.enable_manual_intercept(True)

    req = ProxyRequest(
        url="https://bank.corp/transfer",
        host="bank.corp",
        headers={"X-Amount": "100"},
    )

    # Simulate background resolver resolving the intercept
    async def _mock_operator():
        await asyncio.sleep(0.05)
        pending = tamper.get_pending_intercepts()
        assert len(pending) == 1
        assert pending[0].id == req.id

        # Modify request and forward
        mod = req.model_copy()
        mod.headers["X-Amount"] = "5000"
        tamper.resolve_intercept(req.id, InterceptDecision.EDIT_AND_FORWARD, mod)

    asyncio.create_task(_mock_operator())

    final_req, was_intercepted = await tamper.handle_manual_intercept(req, timeout=2.0)
    assert was_intercepted is True
    assert final_req is not None
    assert final_req.headers["X-Amount"] == "5000"


def test_safe_dsl_evaluator_functions() -> None:
    """Verifies extended DSL helper functions (hash, urlencode, base64, regex, etc.)."""
    resp = httpx.Response(
        status_code=200,
        headers={"Server": "nginx/1.24.0", "X-Custom-Token": "secret123"},
        text="Welcome administrator! Your hash is 5f4dcc3b5aa765d61d8327deb882cf99",
    )

    assert SafeDslEvaluator.evaluate("status_code == 200", resp) is True
    assert SafeDslEvaluator.evaluate("contains(body, 'administrator')", resp) is True
    assert SafeDslEvaluator.evaluate("starts_with(to_lower(header), 'server: nginx')", resp) is True
    assert (
        SafeDslEvaluator.evaluate("md5('password') == '5f4dcc3b5aa765d61d8327deb882cf99'", resp)
        is True
    )
    assert SafeDslEvaluator.evaluate("base64_decode(base64('admin')) == 'admin'", resp) is True
    assert SafeDslEvaluator.evaluate("regex('nginx/[0-9.]+', header)", resp) is True


@pytest.mark.asyncio
async def test_template_engine_multi_step_flow() -> None:
    """Verifies multi-step template execution: step 1 extracts token, step 2 uses token in request."""
    # Build a 2-step template
    template = SecurityTemplate(
        id="multi-step-csrf-test",
        info=TemplateInfo(
            name="Multi-Step Auth & Token Verification",
            author="netspecter",
            severity=RiskSeverity.HIGH,
            description="Tests token extraction in step 1 and exploitation in step 2",
        ),
        http=[
            # Step 1: Internal token grab step
            HttpRequestStep(
                method="GET",
                path=["/api/v1/auth/token"],
                internal=True,
                extractors=[
                    Extractor(
                        name="csrf_val",
                        type=ExtractorType.REGEX,
                        part=MatcherPart.BODY,
                        regex=[r'token="([a-zA-Z0-9]+)"'],
                        export_as="csrf_token",
                    )
                ],
            ),
            # Step 2: Main payload using extracted {{csrf_token}}
            HttpRequestStep(
                method="POST",
                path=["/api/v1/action"],
                headers={"X-CSRF-Token": "{{csrf_token}}"},
                body='{"action": "update_role", "token": "{{csrf_token}}"}',
                matchers=[
                    Matcher(
                        type=MatcherType.WORD,
                        part=MatcherPart.BODY,
                        words=["role_updated_success"],
                    )
                ],
            ),
        ],
    )

    # Mock transport simulating responses for step 1 and step 2
    def mock_handler(request: httpx.Request) -> httpx.Response:
        url_path = request.url.path
        if url_path == "/api/v1/auth/token":
            return httpx.Response(200, text='<html>token="abc123xyz"</html>')
        elif url_path == "/api/v1/action":
            hdr = request.headers.get("X-CSRF-Token")
            body_text = request.read().decode()
            if hdr == "abc123xyz" and "abc123xyz" in body_text:
                return httpx.Response(200, text='{"status": "role_updated_success"}')
            return httpx.Response(403, text='{"error": "invalid_token"}')
        return httpx.Response(404)

    transport = httpx.MockTransport(mock_handler)
    engine = TemplateEngine(
        base_url="https://test.local",
        templates=[template],
        transport=transport,
    )

    report = await engine.run()
    assert report.templates_executed == 1
    assert len(report.matches) == 1
    assert report.matches[0].template_id == "multi-step-csrf-test"
    assert report.matches[0].step_index == 1
    assert "role_updated_success" in report.matches[0].matched_data
