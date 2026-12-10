"""
Regression tests for Turkish (i18n) localization and false-positive guards across
TemplateEngine, CMDi, Open Redirect, Payment Card PII, and TLS Cipher classification.
"""

from __future__ import annotations

import httpx
import pytest

from netspecter.core.i18n import (
    is_turkish,
    set_language,
    t,
    tr_upper,
    translate_category,
    translate_finding_title,
    translate_remediation,
    translate_severity,
)
from netspecter.core.models import NetSpecterReport, RiskSeverity, WebFinding
from netspecter.crypto.ciphers import TlsCipherClassifier
from netspecter.crypto.models import CipherSuiteStrength, TlsProtocolVersion
from netspecter.reporting.executive import generate_executive_report
from netspecter.reporting.html_reporter import render_html_report
from netspecter.secrets.engine import AsyncSecretScanner
from netspecter.templates.loader import TemplateLoader
from netspecter.templates.runner import TemplateEngine
from netspecter.web.cmdi_audit import audit_cmdi
from netspecter.web.redirect_audit import CANARY_HOST, audit_open_redirect


def test_turkish_i18n_translations_and_reports() -> None:
    """Verifies Turkish translation helpers, summary labels, and HTML/Executive report rendering."""
    set_language("tr")
    assert is_turkish() is True
    assert t("CRITICAL:         ") == "KRİTİK:           "
    assert t("MISSION SCOPE") == "GÖREV KAPSAMI"
    assert tr_upper("Kapsamlı Güvenlik Denetimi") == "KAPSAMLI GÜVENLİK DENETİMİ"
    assert translate_severity("CRITICAL") == "KRİTİK"
    assert translate_category("Security Headers") == "Eksik Güvenlik Başlıkları"
    assert "HSTS" in translate_finding_title("Missing Security Header: Strict-Transport-Security")
    assert "Strict-Transport-Security" in translate_remediation(
        "Configure 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."
    )

    rep = NetSpecterReport(target="ornek.com.tr", scan_type="comprehensive")
    rep.all_findings.append(
        WebFinding(
            category="Security Headers",
            title="Missing Security Header: Content-Security-Policy",
            severity=RiskSeverity.HIGH,
            endpoint="https://ornek.com.tr",
            remediation="Define a restrictive Content-Security-Policy disallowing 'unsafe-inline'.",
            cwe_id="CWE-1021",
        )
    )
    rep.calculate_summary()

    tech_html = render_html_report(rep)
    assert "Güvenlik Denetim Raporu" in tech_html
    assert "Eksik Güvenlik Başlıkları" in tech_html

    exec_html = generate_executive_report(rep)
    assert "Üst Düzey Yönetici Siber Güvenlik Denetim Raporu" in exec_html


@pytest.mark.asyncio
async def test_template_no_false_positive_on_dns_word_or_location_reflection() -> None:
    """Ensures Spring Cloud OAST and Confluence OGNL templates do not false-positive on normal HTML/301s."""
    all_tmpls = TemplateLoader.load_builtin_templates()
    target_tmpls = [
        tmpl
        for tmpl in all_tmpls
        if tmpl.id in ("cve-2022-22963-spring-cloud-function", "cve-2022-26134-confluence-ognl")
    ]
    assert len(target_tmpls) == 2

    def _handler(request: httpx.Request) -> httpx.Response:
        # Simulate HTTP -> HTTPS 301 reflecting request URI in Location, and HTML containing 'dns-prefetch'
        if request.method == "GET":
            return httpx.Response(
                301,
                headers={"Location": f"https://blog.example.com{request.url.raw_path.decode()}"},
                text='<link rel="dns-prefetch" href="//fonts.googleapis.com">',
            )
        return httpx.Response(
            200,
            text='<html><head><link rel="dns-prefetch" href="//cdn.example.com"></head><body>WordPress</body></html>',
        )

    engine = TemplateEngine(
        base_url="http://blog.example.com",
        templates=target_tmpls,
        transport=httpx.MockTransport(_handler),
    )
    rep = await engine.run()
    assert len(rep.matches) == 0


@pytest.mark.asyncio
async def test_cmdi_no_false_positive_on_ifs_reflection_or_preexisting_1160() -> None:
    """Ensures search pages reflecting ';echo${IFS}canary' or containing '1160' do not trigger CMDi."""

    async def _handler(request: httpx.Request) -> httpx.Response:
        from urllib.parse import parse_qs, urlparse

        q = parse_qs(urlparse(str(request.url)).query).get("s", [""])[0]
        html = f'<html><body data-width="1160"><h1>Search results for: {q}</h1></body></html>'
        return httpx.Response(200, text=html)

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        findings = await audit_cmdi(client, "https://blog.example.com/?s=flight")
        assert findings == []


@pytest.mark.asyncio
async def test_open_redirect_no_false_positive_on_http_to_https_redirect() -> None:
    """Ensures HTTP -> HTTPS 301 preserving query string ?redirect=https://canary... is not flagged."""

    async def _handler(request: httpx.Request) -> httpx.Response:
        https_url = str(request.url).replace("http://", "https://", 1)
        return httpx.Response(301, headers={"Location": https_url})

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as client:
        findings = await audit_open_redirect(
            client,
            "http://blog.example.com/",
            params=["redirect", "url", "next"],
        )
        assert findings == []
        assert CANARY_HOST not in [f.endpoint for f in findings]


def test_payment_card_pii_blocks_low_entropy_and_url_ids_but_detects_real_cards() -> None:
    """Ensures CSS/AdSense/URL 16-digit IDs do not false-positive as credit cards."""
    scanner = AsyncSecretScanner(target="https://blog.example.com")
    benign_html = """
    <script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-2644444444442236"></script>
    <link rel="stylesheet" href="/wp-content/uploads/2644111111112236/base.css">
    """
    assert scanner.scan_text(benign_html, "https://blog.example.com") == []

    leaked_js = 'const card = "4532-0150-1234-5671";'
    real_findings = scanner.scan_text(leaked_js, "https://blog.example.com/checkout.js")
    assert any(f.rule_name == "Payment Card Number (Luhn Validated)" for f in real_findings)


def test_tls12_hyphenated_gcm_cipher_classified_as_gcm() -> None:
    """Ensures OpenSSL hyphenated TLS 1.2 GCM ciphers are classified as AES-128-GCM, not CBC."""
    finding = TlsCipherClassifier.parse_cipher_suite(
        "ECDHE-ECDSA-AES128-GCM-SHA256", TlsProtocolVersion.TLS1_2
    )
    assert finding.encryption == "AES-128-GCM"
    assert finding.bits == 128
    assert finding.strength == CipherSuiteStrength.RECOMMENDED
