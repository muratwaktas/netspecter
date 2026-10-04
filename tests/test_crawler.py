"""Unit tests for NetSpecter Web Crawler and Attack Surface Mapping Engine."""

from __future__ import annotations

import httpx
import pytest

from netspecter.core.models import RiskSeverity
from netspecter.crawler.api_prober import ApiSurfaceProber
from netspecter.crawler.engine import AsyncCrawlerEngine, canonicalize_url
from netspecter.crawler.parser import HTMLAttackSurfaceParser, extract_url_parameters
from netspecter.crawler.robots import RobotsAnalyzer


def test_canonicalize_url():
    """Verify URL fragment stripping and query parameter sorting."""
    url1 = "https://example.com/search?b=2&a=1#section3"
    assert canonicalize_url(url1) == "https://example.com/search?a=1&b=2"

    url2 = "http://EXAMPLE.COM:8080/path/"
    assert canonicalize_url(url2) == "http://example.com:8080/path/"


def test_extract_url_parameters():
    """Verify standard and sensitive query parameter extraction."""
    url = "https://example.com/api/data?session_id=abc&user=john&api_key=secret123&page=1"
    all_params, sensitive = extract_url_parameters(url)

    assert set(all_params) == {"session_id", "user", "api_key", "page"}
    assert "api_key" in sensitive


def test_html_parser_forms_security_analysis():
    """Verify DOM form extraction, CSRF detection, and insecure GET password warnings."""
    html_content = """
    <!DOCTYPE html>
    <html>
    <head><title>Test App Portal</title></head>
    <body>
        <!-- Form 1: Secure POST form with CSRF -->
        <form action="/login" method="POST">
            <input type="text" name="username">
            <input type="password" name="password">
            <input type="hidden" name="csrf_token" value="xyz987">
            <button type="submit">Login</button>
        </form>

        <!-- Form 2: Insecure POST form missing CSRF token -->
        <form action="/update-email" method="POST">
            <input type="email" name="email">
            <input type="submit" value="Update">
        </form>

        <!-- Form 3: Vulnerable GET form with password input (CWE-598) -->
        <form action="/search-login" method="GET">
            <input type="text" name="user">
            <input type="password" name="pwd">
        </form>
    </body>
    </html>
    """

    parser = HTMLAttackSurfaceParser(base_url="https://example.com/portal")
    parser.feed(html_content)

    assert parser.title == "Test App Portal"
    assert len(parser.forms) == 3

    # Form 1: Login
    f1 = parser.forms[0]
    assert f1.method == "POST"
    assert f1.has_csrf_token is True
    assert f1.csrf_token_field == "csrf_token"
    assert len(f1.issues) == 0

    # Form 2: Email update missing CSRF
    f2 = parser.forms[1]
    assert f2.method == "POST"
    assert f2.has_csrf_token is False
    assert any("CWE-352" in issue for issue in f2.issues)

    # Form 3: Password via GET
    f3 = parser.forms[2]
    assert f3.method == "GET"
    assert f3.is_insecure_transmission is True
    assert any("CWE-598" in issue for issue in f3.issues)


def test_html_parser_links_scripts_and_api_extraction():
    """Verify extraction of standard links, script srcs, and regex inline API routes."""
    html_content = """
    <html>
    <body>
        <a href="/about">About Us</a>
        <a href="https://external.com/privacy">External</a>
        <script src="/static/js/app.js"></script>
        <script>
            const endpoint = '/api/v1/users';
            fetch('/api/v2/transactions/list');
        </script>
    </body>
    </html>
    """

    parser = HTMLAttackSurfaceParser(base_url="https://example.com/dashboard")
    parser.feed(html_content)

    assert "https://example.com/about" in parser.links
    assert "https://external.com/privacy" in parser.links
    assert "https://example.com/static/js/app.js" in parser.script_srcs
    assert "https://example.com/api/v1/users" in parser.api_routes
    assert "https://example.com/api/v2/transactions/list" in parser.api_routes


@pytest.mark.asyncio
async def test_robots_analyzer():
    """Verify parsing and sensitive path disclosure detection in robots.txt."""
    robots_text = """
    User-agent: *
    Disallow: /admin
    Disallow: /staging/backup
    Disallow: /images/
    """

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=robots_text)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        analyzer = RobotsAnalyzer(base_url="https://example.com")
        disallowed, findings = await analyzer.analyze(client=client)

        assert "/admin" in disallowed
        assert "/staging/backup" in disallowed
        assert "/images/" in disallowed
        assert len(findings) == 1
        assert findings[0].severity == RiskSeverity.LOW
        assert "Sensitive Paths Disclosed" in findings[0].title


@pytest.mark.asyncio
async def test_api_surface_prober():
    """Verify detection of OpenAPI/Swagger specs and GraphQL schema introspection."""

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/openapi.json":
            return httpx.Response(
                200,
                text='{"openapi": "3.0.0", "info": {"title": "Test API"}}',
                headers={"content-type": "application/json"},
            )
        if path == "/graphql" and request.method == "POST":
            return httpx.Response(
                200,
                text='{"data": {"__schema": {"types": [{"name": "User"}]}}}',
                headers={"content-type": "application/json"},
            )
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        prober = ApiSurfaceProber(base_url="https://example.com")
        apis, findings = await prober.probe(client=client)

        assert len(apis) == 2
        spec_types = [a.spec_type for a in apis]
        assert "OpenAPI Specification (JSON)" in spec_types
        assert "GraphQL API (Introspection Enabled)" in spec_types

        finding_titles = [f.title for f in findings]
        assert any("OpenAPI" in t for t in finding_titles)
        assert any("GraphQL" in t for t in finding_titles)


@pytest.mark.asyncio
async def test_crawler_engine_bfs_mock():
    """Verify AsyncCrawlerEngine link traversal, depth limits, and scope confinement."""
    page_root = """
    <html>
        <head><title>Root Page</title></head>
        <body>
            <a href="/subpage1">Sub 1</a>
            <a href="/subpage2">Sub 2</a>
            <a href="https://external-domain.com/landing">External Site</a>
        </body>
    </html>
    """
    page_sub1 = """
    <html>
        <head><title>Subpage 1</title></head>
        <body>
            <form action="/login" method="POST">
                <input type="password" name="password">
            </form>
            <a href="/deep">Deep Page</a>
        </body>
    </html>
    """

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path in ("/", ""):
            return httpx.Response(200, text=page_root, headers={"content-type": "text/html"})
        if path == "/subpage1":
            return httpx.Response(200, text=page_sub1, headers={"content-type": "text/html"})
        if path == "/subpage2":
            return httpx.Response(
                200,
                text="<html><body>Static Page</body></html>",
                headers={"content-type": "text/html"},
            )
        if path == "/deep":
            return httpx.Response(
                200, text="<html><body>Deepest</body></html>", headers={"content-type": "text/html"}
            )
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(handler)

    crawler = AsyncCrawlerEngine(
        target_url="https://example.com/",
        max_depth=1,  # Should crawl root and direct links (/subpage1, /subpage2), but NOT /deep
        max_urls=10,
        concurrency=2,
        probe_apis=False,
        parse_robots=False,
    )

    # Monkeypatch AsyncClient inside crawler.crawl to use MockTransport
    original_client_cls = httpx.AsyncClient

    def mock_client_factory(*args, **kwargs):
        kwargs["transport"] = transport
        return original_client_cls(*args, **kwargs)

    import httpx as httpx_module

    old_async_client = httpx_module.AsyncClient
    httpx_module.AsyncClient = mock_client_factory

    try:
        crawl_report = await crawler.crawl()
    finally:
        httpx_module.AsyncClient = old_async_client

    assert crawl_report.total_crawled >= 3
    discovered_urls = [ep.url for ep in crawl_report.endpoints]
    assert "https://example.com/" in discovered_urls
    assert "https://example.com/subpage1" in discovered_urls
    assert "https://example.com/subpage2" in discovered_urls
    # External domain must NOT be crawled
    assert not any("external-domain.com" in u for u in discovered_urls)
    # /deep should not be crawled because depth was capped at 1
    assert "https://example.com/deep" not in discovered_urls

    # Check that form in subpage1 was extracted and CSRF vulnerability was caught
    assert len(crawl_report.forms) == 1
    assert crawl_report.forms[0].has_csrf_token is False
    assert any(
        "State-Changing Form Missing Anti-CSRF Token" in f.title for f in crawl_report.findings
    )
