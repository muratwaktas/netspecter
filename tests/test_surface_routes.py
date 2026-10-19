"""
Tests for NetSpecter Dashboard EASM (External Attack Surface Management) REST API routes.
Validates /api/surface/discover, /api/surface/takeover, /api/surface/graph, and /api/surface/diff.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from netspecter.core.models import (
    HostFinding,
    NetSpecterReport,
    PortFinding,
    PortStatus,
    RiskSeverity,
    WebFinding,
)
from netspecter.dashboard.app import create_app
from netspecter.dashboard.models import ScanRequest
from netspecter.dashboard.storage import scan_storage
from netspecter.surface.models import (
    AsnRecord,
    CertificateTransparencyRecord,
    TakeoverFinding,
    TakeoverFingerprint,
    TakeoverStatus,
)


@pytest.fixture
def app():
    return create_app()


@pytest.fixture
async def client(app):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


@pytest.mark.asyncio
async def test_surface_discover_endpoint(client):
    """Test /api/surface/discover with mock CT logs and ASN lookup."""
    fake_records = [
        CertificateTransparencyRecord(
            domain="api.example.com",
            san_entries=["api.example.com", "admin.example.com"],
            issuer_name="Let's Encrypt",
        )
    ]
    fake_asn = AsnRecord(
        asn=13335,
        org="Cloudflare, Inc.",
        cidr="1.1.1.0/24",
        country="US",
    )

    with (
        patch(
            "netspecter.surface.ct_logs.CertificateTransparencyEngine.query_domain",
            new_callable=AsyncMock,
            return_value=fake_records,
        ),
        patch(
            "netspecter.surface.asn.AsnLookupEngine.lookup",
            new_callable=AsyncMock,
            return_value=fake_asn,
        ),
    ):
        resp = await client.post(
            "/api/surface/discover",
            json={"domain": "example.com", "ct_logs": True, "asn_lookup": True},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["domain"] == "example.com"
        assert "api.example.com" in data["subdomains"]
        assert data["asn"]["asn"] == 13335
        assert data["asn"]["org"] == "Cloudflare, Inc."
        assert len(data["ct_records"]) == 1


@pytest.mark.asyncio
async def test_surface_takeover_endpoint(client):
    """Test /api/surface/takeover with vulnerable CNAME finding."""
    fake_findings = [
        TakeoverFinding(
            subdomain="blog.example.com",
            domain="blog.example.com",
            cname="user.github.io",
            cname_target="user.github.io",
            service_name="GitHub Pages",
            status=TakeoverStatus.VULNERABLE,
            severity=RiskSeverity.HIGH,
            evidence="There isn't a GitHub Pages site here",
            fingerprint=TakeoverFingerprint(name="GitHub Pages"),
        )
    ]

    with patch(
        "netspecter.surface.takeover.SubdomainTakeoverDetector.scan_domains",
        new_callable=AsyncMock,
        return_value=fake_findings,
    ):
        resp = await client.post(
            "/api/surface/takeover",
            json={"domains": ["blog.example.com"], "concurrency": 5},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["total_audited"] == 1
        assert data["vulnerable_count"] == 1
        assert len(data["findings"]) == 1
        assert data["findings"][0]["service_name"] == "GitHub Pages"
        assert data["findings"][0]["status"] == "vulnerable"


@pytest.mark.asyncio
async def test_surface_graph_endpoint(client):
    """Test /api/surface/graph/{scan_id} returns attack surface graph."""
    rep = NetSpecterReport(target="corp.internal")
    rep.hosts = [
        HostFinding(
            ip="192.168.1.10",
            hostname="corp.internal",
            is_up=True,
            ports=[
                PortFinding(port=80, status=PortStatus.OPEN),
                PortFinding(port=443, status=PortStatus.OPEN),
            ],
        )
    ]
    rep.all_findings = [
        WebFinding(
            id="vuln-1",
            title="SQL Injection in Login Form",
            severity=RiskSeverity.CRITICAL,
            endpoint="http://corp.internal/login",
            category="Injection",
        )
    ]
    scan_id = "test-scan-graph"
    await scan_storage.create_scan(scan_id, ScanRequest(target="corp.internal"))
    await scan_storage.complete_scan(scan_id, rep, 3.5)

    resp = await client.get(f"/api/surface/graph/{scan_id}")
    assert resp.status_code == 200
    data = resp.json()
    assert "nodes" in data
    assert "edges" in data
    assert any(n["label"] == "corp.internal" or n["id"] == "corp.internal" for n in data["nodes"])


@pytest.mark.asyncio
async def test_surface_diff_endpoint(client):
    """Test /api/surface/diff compares two scan reports and returns drift report."""
    rep1 = NetSpecterReport(target="example.com")
    rep1.hosts = [
        HostFinding(
            ip="93.184.216.34",
            ports=[PortFinding(port=80, status=PortStatus.OPEN)],
        )
    ]

    rep2 = NetSpecterReport(target="example.com")
    rep2.hosts = [
        HostFinding(
            ip="93.184.216.34",
            ports=[
                PortFinding(port=80, status=PortStatus.OPEN),
                PortFinding(port=8080, status=PortStatus.OPEN),  # New port
            ],
        )
    ]
    rep2.subdomains = ["new.example.com"]

    scan1 = "test-scan-diff-1"
    await scan_storage.create_scan(scan1, ScanRequest(target="example.com"))
    await scan_storage.complete_scan(scan1, rep1, 2.0)

    scan2 = "test-scan-diff-2"
    await scan_storage.create_scan(scan2, ScanRequest(target="example.com"))
    await scan_storage.complete_scan(scan2, rep2, 2.5)

    resp = await client.post(
        "/api/surface/diff",
        json={"base_scan_id": scan1, "compare_scan_id": scan2},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "added_subdomains" in data
    assert "added_ports" in data
    assert "8080" in str(data["added_ports"])
