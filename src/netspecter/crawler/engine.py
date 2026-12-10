"""Asynchronous Web Crawler and Attack Surface Mapping Engine.

High-concurrency, non-blocking BFS crawler extracting endpoints, DOM forms,
API routes, and evaluating security misconfigurations across the target scope.
"""

from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse

import httpx

from netspecter.core.http import create_http_client
from netspecter.core.logger import get_logger
from netspecter.core.models import (
    CrawlAuditReport,
    DiscoveredEndpoint,
    DiscoveredForm,
    RiskSeverity,
    WebFinding,
)
from netspecter.crawler.api_prober import ApiSurfaceProber
from netspecter.crawler.parser import HTMLAttackSurfaceParser, extract_url_parameters
from netspecter.crawler.robots import RobotsAnalyzer

logger = get_logger("crawler.engine")

# Extensions to skip (binary/media/archives)
IGNORED_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".ico",
        ".webp",
        ".bmp",
        ".mp4",
        ".webm",
        ".mp3",
        ".wav",
        ".ogg",
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".zip",
        ".tar",
        ".gz",
        ".rar",
        ".7z",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".exe",
        ".bin",
        ".dmg",
        ".iso",
    }
)


def canonicalize_url(raw_url: str) -> str:
    """Normalize URL by stripping fragments and sorting query parameters."""
    parsed = urlparse(raw_url.strip())
    # Canonicalize path: strip duplicate slashes
    path = parsed.path or "/"

    # Sort query parameters
    query_tuples = sorted(parse_qsl(parsed.query))
    sorted_query = urlencode(query_tuples)

    # Reconstruct
    scheme = parsed.scheme.lower()
    netloc = parsed.netloc.lower()
    if sorted_query:
        return f"{scheme}://{netloc}{path}?{sorted_query}"
    return f"{scheme}://{netloc}{path}"


class AsyncCrawlerEngine:
    """High-speed asynchronous BFS crawler for attack surface mapping."""

    def __init__(
        self,
        target_url: str = "",
        max_depth: int = 2,
        max_urls: int = 50,
        concurrency: int = 10,
        rate_limit_delay: float = 0.0,
        timeout: float = 10.0,
        proxy: str | None = None,
        probe_apis: bool = True,
        parse_robots: bool = True,
        allowed_domains: list[str] | None = None,
        user_agent: str = "NetSpecter-Security-Crawler/1.0",
        headers: list[str] | dict[str, str] | None = None,
        cookies: list[str] | str | dict[str, str] | None = None,
        http2: bool = True,
        retries: int = 3,
        transport: httpx.AsyncBaseTransport | None = None,
        target: str | None = None,
    ) -> None:
        raw_url = target_url or target or ""
        self.target_url = canonicalize_url(raw_url)
        self.max_depth = max_depth
        self.max_urls = max_urls
        self.concurrency = concurrency
        self.rate_limit_delay = rate_limit_delay
        self.timeout = timeout
        self.proxy = proxy
        self.probe_apis = probe_apis
        self.parse_robots = parse_robots
        self.user_agent = user_agent
        self.headers = headers
        self.cookies = cookies
        self.http2 = http2
        self.retries = retries
        self.transport = transport

        parsed = urlparse(self.target_url)
        self.base_domain = parsed.netloc
        self.allowed_domains = allowed_domains or [self.base_domain]

    def is_in_scope(self, url: str) -> bool:
        """Verify if URL belongs to the allowed scope domains."""
        try:
            parsed = urlparse(url)
            netloc = parsed.netloc.lower()
            if not netloc:
                return False

            # Check if domain matches any allowed domain (or subdomain)
            for domain in self.allowed_domains:
                domain_l = domain.lower()
                if netloc == domain_l or netloc.endswith(f".{domain_l}"):
                    # Ignore blacklisted file extensions
                    path = parsed.path.lower()
                    if any(path.endswith(ext) for ext in IGNORED_EXTENSIONS):
                        return False
                    return True
            return False
        except Exception:
            return False

    async def crawl(self) -> CrawlAuditReport:
        """Execute asynchronous attack surface discovery.

        Returns:
            CrawlAuditReport populated with endpoints, forms, APIs, and findings.
        """
        logger.info(
            f"Starting web attack surface crawl on {self.target_url} (depth={self.max_depth}, max={self.max_urls})"
        )

        visited: set[str] = set()
        queue: asyncio.Queue[tuple[str, int, str | None]] = asyncio.Queue()

        discovered_endpoints: list[DiscoveredEndpoint] = []
        discovered_forms: list[DiscoveredForm] = []
        seen_form_signatures: set[tuple[str, str, tuple[tuple[str, str], ...]]] = set()
        findings: list[WebFinding] = []

        # Enqueue start URL
        await queue.put((self.target_url, 0, None))
        visited.add(self.target_url)

        semaphore = asyncio.Semaphore(self.concurrency)

        client = create_http_client(
            verify_ssl=False,
            timeout=self.timeout,
            proxy=self.proxy,
            http2=self.http2,
            headers=self.headers,
            cookies=self.cookies,
            max_retries=self.retries,
            transport=self.transport,
        )

        async with client:
            # Launch auxiliary reconnaissance tasks concurrently
            async def run_robots() -> tuple[list[str], list[WebFinding]]:
                if self.parse_robots:
                    analyzer = RobotsAnalyzer(
                        self.target_url, timeout=min(self.timeout, 5.0), proxy=self.proxy
                    )
                    return await analyzer.analyze(client=client)
                return [], []

            async def run_apis() -> tuple[list[Any], list[WebFinding]]:
                if self.probe_apis:
                    prober = ApiSurfaceProber(
                        self.target_url, timeout=min(self.timeout, 4.0), proxy=self.proxy
                    )
                    return await prober.probe(client=client)
                return [], []

            robots_task = asyncio.create_task(run_robots())
            apis_task = asyncio.create_task(run_apis())

            detected_server_banner: str | None = None

            # Parallel Worker Task for URL Crawling
            async def worker() -> None:
                nonlocal detected_server_banner
                while True:
                    try:
                        current_url, depth, source = await queue.get()
                    except asyncio.CancelledError:
                        break

                    try:
                        if len(discovered_endpoints) >= self.max_urls:
                            queue.task_done()
                            continue

                        if self.rate_limit_delay > 0:
                            await asyncio.sleep(self.rate_limit_delay)

                        async with semaphore:
                            try:
                                response = await client.get(current_url)
                                status_code = response.status_code
                                content_type = response.headers.get("content-type", "").lower()
                                content_length = len(response.content)
                                if detected_server_banner is None:
                                    detected_server_banner = response.headers.get(
                                        "server"
                                    ) or response.headers.get("x-powered-by")
                            except Exception as e:
                                logger.debug(f"Request failed for {current_url}: {e}")
                                queue.task_done()
                                continue

                        params, sensitive_params = extract_url_parameters(current_url)

                        # Check for sensitive query parameters in URL (CWE-598)
                        if sensitive_params:
                            findings.append(
                                WebFinding(
                                    category="Information Disclosure",
                                    title="Sensitive Credentials/Tokens in URL Query String",
                                    severity=RiskSeverity.LOW,
                                    endpoint=current_url,
                                    description=(
                                        f"Endpoint URL contains sensitive parameter names: {', '.join(sensitive_params)}. "
                                        "Passing tokens, passwords, or keys in GET requests leaks them in browser history, "
                                        "proxy caches, and Referer headers."
                                    ),
                                    evidence=f"Parameters identified: {sensitive_params}",
                                    remediation="Transmit sensitive tokens in HTTP Authorization headers or POST request bodies.",
                                    owasp_tag="A04:2021-Insecure Design",
                                    cwe_id="CWE-598",
                                )
                            )

                        page_title: str | None = None

                        # If HTML, parse attack surface elements
                        if "text/html" in content_type or "xhtml" in content_type:
                            html_text = response.text
                            parser = HTMLAttackSurfaceParser(current_url)
                            try:
                                parser.feed(html_text)
                            except Exception as parse_err:
                                logger.debug(f"HTML parse error on {current_url}: {parse_err}")

                            page_title = parser.title

                            # Aggregate discovered forms (deduplicated across pages)
                            for form in parser.forms:
                                form_sig = (
                                    form.action_url,
                                    form.method.upper(),
                                    tuple((i.name or "", i.input_type or "") for i in form.inputs),
                                )
                                if form_sig in seen_form_signatures:
                                    continue
                                seen_form_signatures.add(form_sig)
                                discovered_forms.append(form)

                                # Form Vulnerability Findings
                                if (
                                    form.is_insecure_transmission
                                    and form.has_password_field
                                    and form.method == "GET"
                                ):
                                    findings.append(
                                        WebFinding(
                                            category="Authentication & Session",
                                            title="Password Transmitted via Insecure GET Form",
                                            severity=RiskSeverity.HIGH,
                                            endpoint=form.page_url,
                                            description=(
                                                f"Form on {form.page_url} (action: {form.action_url}) uses the GET method "
                                                "with password input fields. User credentials will be exposed in plaintext query "
                                                "strings, access logs, and referrer headers."
                                            ),
                                            evidence=f"Form Action: {form.action_url} | Method: GET | Inputs: {[i.name for i in form.inputs]}",
                                            remediation="Change form submission method to POST over HTTPS (TLS).",
                                            owasp_tag="A07:2021-Identification and Authentication Failures",
                                            cwe_id="CWE-598",
                                        )
                                    )

                                if form.method in ("POST", "PUT") and not form.has_csrf_token:
                                    findings.append(
                                        WebFinding(
                                            category="Broken Access Control",
                                            title="State-Changing Form Missing Anti-CSRF Token",
                                            severity=RiskSeverity.MEDIUM,
                                            endpoint=form.page_url,
                                            description=(
                                                f"Form on {form.page_url} submitting via {form.method} does not contain an "
                                                "unpredictable anti-CSRF token. If this form performs sensitive state changes, "
                                                "it may be vulnerable to Cross-Site Request Forgery."
                                            ),
                                            evidence=f"Action: {form.action_url} | Method: {form.method} | Fields: {[i.name for i in form.inputs]}",
                                            remediation=(
                                                "Implement Synchronizer Token Pattern or SameSite cookie protections "
                                                "to prevent unauthorized forged requests."
                                            ),
                                            owasp_tag="A01:2021-Broken Access Control",
                                            cwe_id="CWE-352",
                                        )
                                    )

                            # Enqueue new links if within depth limit
                            candidate_urls = parser.links.union(parser.api_routes)
                            if depth < self.max_depth and len(visited) < self.max_urls:
                                for next_url in candidate_urls:
                                    canon = canonicalize_url(next_url)
                                    if canon not in visited and self.is_in_scope(canon):
                                        visited.add(canon)
                                        await queue.put((canon, depth + 1, current_url))

                        # Save endpoint
                        endpoint_obj = DiscoveredEndpoint(
                            url=current_url,
                            method="GET",
                            status_code=status_code,
                            content_type=content_type,
                            content_length=content_length,
                            title=page_title,
                            depth=depth,
                            source_url=source,
                            parameters=params,
                            sensitive_parameters=sensitive_params,
                        )
                        discovered_endpoints.append(endpoint_obj)

                    finally:
                        queue.task_done()

            # Start worker pool
            workers = [asyncio.create_task(worker()) for _ in range(self.concurrency)]

            # Wait until queue is exhausted
            await queue.join()

            # Cancel idle workers
            for w in workers:
                w.cancel()
            await asyncio.gather(*workers, return_exceptions=True)

            # Collect background reconnaissance tasks
            disallowed_paths = []
            try:
                r_paths, r_findings = await robots_task
                disallowed_paths = r_paths
                findings.extend(r_findings)
            except Exception as e:
                logger.debug(f"Robots task failed: {e}")

            api_surfaces = []
            try:
                apis, api_findings = await apis_task
                api_surfaces = apis
                findings.extend(api_findings)
            except Exception as e:
                logger.debug(f"APIs task failed: {e}")

        logger.info(
            f"Crawl completed. Discovered {len(discovered_endpoints)} endpoints, "
            f"{len(discovered_forms)} forms, {len(api_surfaces)} API surfaces."
        )

        return CrawlAuditReport(
            target_url=self.target_url,
            base_domain=self.base_domain,
            max_depth=self.max_depth,
            total_crawled=len(discovered_endpoints),
            server_banner=detected_server_banner,
            endpoints=discovered_endpoints,
            forms=discovered_forms,
            api_surfaces=api_surfaces,
            disallowed_robot_paths=disallowed_paths,
            findings=findings,
        )
