"""
Tests for NetSpecter Multi-Format Report Generators (JSON, SARIF, HTML).
"""

import json
from pathlib import Path

from netspecter.core.models import (
    ApiSpecFinding,
    CrawlAuditReport,
    DiscoveredEndpoint,
    DiscoveredForm,
    DnsAuditReport,
    DnsRecord,
    EmailSecurityAudit,
    FormInput,
    HostFinding,
    NetSpecterReport,
    PortFinding,
    PortStatus,
    RiskSeverity,
    ServiceInfo,
    SubdomainFinding,
    WafAuditReport,
    WafMatch,
    WebFinding,
)
from netspecter.reporting.html_reporter import export_html_report
from netspecter.reporting.json_reporter import export_json_report
from netspecter.reporting.sarif_reporter import export_sarif_report


def build_sample_report() -> NetSpecterReport:
    report = NetSpecterReport(target="test.example.com", scan_type="comprehensive")

    p80 = PortFinding(
        port=80, status=PortStatus.OPEN, service=ServiceInfo(name="HTTP", product="nginx/1.24")
    )
    p443 = PortFinding(
        port=443, status=PortStatus.OPEN, service=ServiceInfo(name="HTTPS", product="nginx/1.24")
    )
    host = HostFinding(ip="93.184.216.34", hostname="example.com", ports=[p80, p443])
    report.hosts = [host]

    finding = WebFinding(
        category="Security Headers",
        title="Missing Security Header: Content-Security-Policy",
        severity=RiskSeverity.HIGH,
        endpoint="https://example.com",
        description="CSP header is missing.",
        remediation="Add Content-Security-Policy.",
        owasp_tag="A03:2021-Injection",
        cwe_id="CWE-1021",
    )
    report.all_findings = [finding]

    report.dns_audit = DnsAuditReport(
        domain="test.example.com",
        records=[
            DnsRecord(record_type="A", value="93.184.216.34", ttl=300),
            DnsRecord(record_type="TXT", value="v=spf1 mx -all", ttl=300),
        ],
        nameservers=["ns1.example.com", "ns2.example.com"],
        mail_security=EmailSecurityAudit(has_spf=True, spf_record="v=spf1 mx -all"),
        subdomains=[
            SubdomainFinding(subdomain="api.test.example.com", ips=["93.184.216.35"]),
            SubdomainFinding(subdomain="blog.test.example.com", cname="test.github.io"),
        ],
    )

    report.waf_audit = WafAuditReport(
        target_url="https://test.example.com",
        detected=True,
        primary_waf="Cloudflare (95.0%)",
        all_matches=[
            WafMatch(
                provider="Cloudflare",
                confidence=95.0,
                category="WAF & CDN",
                matched_headers=["server: cloudflare", "cf-ray: 123456"],
                matched_cookies=["__cf_bm"],
            )
        ],
    )

    report.crawl_audit = CrawlAuditReport(
        target_url="https://test.example.com",
        base_domain="test.example.com",
        total_crawled=2,
        endpoints=[
            DiscoveredEndpoint(
                url="https://test.example.com/api/v1/users", status_code=200, depth=1
            ),
            DiscoveredEndpoint(url="https://test.example.com/login", status_code=200, depth=0),
        ],
        forms=[
            DiscoveredForm(
                page_url="https://test.example.com/login",
                action_url="https://test.example.com/login",
                method="POST",
                has_csrf_token=True,
                inputs=[
                    FormInput(name="username"),
                    FormInput(name="password", input_type="password"),
                ],
            )
        ],
        api_surfaces=[
            ApiSpecFinding(
                endpoint="https://test.example.com/openapi.json",
                spec_type="OpenAPI Specification (JSON)",
                status_code=200,
                exposed=True,
            )
        ],
    )

    report.calculate_summary()
    return report


def test_export_json_report(tmp_path: Path):
    report = build_sample_report()
    json_path = tmp_path / "report.json"
    exported = export_json_report(report, json_path)

    assert Path(exported).exists()
    data = json.loads(Path(exported).read_text(encoding="utf-8"))
    assert data["target"] == "test.example.com"
    assert data["summary"]["open_ports_count"] == 2
    assert data["summary"]["high_findings"] == 1
    assert data["crawl_audit"]["total_crawled"] == 2
    assert len(data["crawl_audit"]["endpoints"]) == 2
    assert len(data["crawl_audit"]["forms"]) == 1


def test_export_sarif_report(tmp_path: Path):
    report = build_sample_report()
    sarif_path = tmp_path / "report.sarif"
    exported = export_sarif_report(report, sarif_path)

    assert Path(exported).exists()
    doc = json.loads(Path(exported).read_text(encoding="utf-8"))
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["tool"]["driver"]["name"] == "NetSpecter"
    assert len(doc["runs"][0]["results"]) == 1
    assert doc["runs"][0]["results"][0]["ruleId"] == "CWE-1021"


def test_export_html_report(tmp_path: Path):
    report = build_sample_report()
    html_path = tmp_path / "report.html"
    exported = export_html_report(report, html_path)

    assert Path(exported).exists()
    content = Path(exported).read_text(encoding="utf-8")
    assert "NetSpecter" in content
    assert "test.example.com" in content
    assert "Missing Security Header: Content-Security-Policy" in content
    assert "nginx/1.24" in content
    assert "Web Attack Surface Map" in content
    assert "OpenAPI Specification" in content
    assert "api/v1/users" in content
