"""
NetSpecter Secret & Credential Scanning Engine.
Audits web pages, JavaScript assets, API responses, and local files for exposed
cloud credentials, private keys, SaaS tokens, and database connection strings.
"""

from __future__ import annotations

import asyncio
import logging
import time
from pathlib import Path

import httpx

from netspecter.core.http import create_http_client
from netspecter.core.models import CrawlAuditReport
from netspecter.secrets.entropy import calculate_shannon_entropy, mask_secret
from netspecter.secrets.models import SecretCategory, SecretFinding, SecretScanReport
from netspecter.secrets.signatures import DUMMY_SECRET_BLOCKLIST, SECRET_RULES
from netspecter.secrets.verifier.registry import SecretVerifierRegistry, get_default_registry

logger = logging.getLogger("netspecter.secrets.engine")


class AsyncSecretScanner:
    """High-concurrency secret and credential detection engine with active verification support."""

    def __init__(
        self,
        target: str,
        crawl_report: CrawlAuditReport | None = None,
        concurrency: int = 10,
        timeout: float = 8.0,
        headers: list[str] | dict[str, str] | None = None,
        cookies: list[str] | str | dict[str, str] | None = None,
        proxy: str | None = None,
        http2: bool = True,
        retries: int = 2,
        transport: httpx.AsyncBaseTransport | None = None,
        verify: bool = False,
        verifier_registry: SecretVerifierRegistry | None = None,
    ) -> None:
        self.target = target
        self.crawl_report = crawl_report
        self.concurrency = concurrency
        self.timeout = timeout
        self.headers = headers
        self.cookies = cookies
        self.proxy = proxy
        self.http2 = http2
        self.retries = retries
        self.transport = transport
        self.verify = verify
        self.verifier_registry = verifier_registry

    def scan_text(self, content: str, source_url: str) -> list[SecretFinding]:
        """
        Scan a body of text (HTML, JavaScript, JSON, source code) against all secret rules.

        Returns:
            list[SecretFinding]: High-confidence, deduplicated secret findings.
        """
        if not content:
            return []

        findings: list[SecretFinding] = []
        seen_matches: set[tuple[str, str]] = set()

        # Split into lines to extract context snippets and line numbers
        lines = content.splitlines()

        for rule in SECRET_RULES:
            # 1. Multi-line patterns (like Private Keys)
            if rule.category == SecretCategory.PRIVATE_KEY:
                matches = rule.pattern.findall(content)
                for raw_match in matches:
                    matched_str = raw_match.strip() if isinstance(raw_match, str) else ""
                    if not matched_str or (rule.name, matched_str[:30]) in seen_matches:
                        continue
                    seen_matches.add((rule.name, matched_str[:30]))

                    entropy = calculate_shannon_entropy(matched_str)
                    masked = mask_secret(matched_str)
                    snippet = matched_str[:120] + "..." if len(matched_str) > 120 else matched_str

                    findings.append(
                        SecretFinding(
                            rule_name=rule.name,
                            category=rule.category,
                            severity=rule.severity,
                            source_url=source_url,
                            raw_secret=matched_str,
                            masked_secret=masked,
                            entropy=round(entropy, 2),
                            line_number=1,
                            context_snippet=snippet,
                            description=rule.description,
                            remediation=rule.remediation,
                            cwe_id=rule.cwe_id,
                        )
                    )
                continue

            # 2. Line-by-line scanning for standard tokens
            for line_idx, line in enumerate(lines, start=1):
                if len(line) > 5000:
                    # Truncate minified lines to avoid regex runaway
                    line_to_scan = line[:5000]
                else:
                    line_to_scan = line

                line_matches = rule.pattern.finditer(line_to_scan)
                for m in line_matches:
                    # If regex has capture groups, take the first group; otherwise take the full match
                    matched_token = m.group(1) if m.groups() else m.group(0)
                    clean_token = matched_token.strip().strip("'\"`")

                    if not clean_token or len(clean_token) < 8:
                        continue

                    # Filter blocklisted dummy/example strings
                    if clean_token.lower() in DUMMY_SECRET_BLOCKLIST:
                        continue

                    # Filter duplicate findings
                    dedup_key = (rule.name, clean_token)
                    if dedup_key in seen_matches:
                        continue

                    # Validate optional custom rules (e.g. Luhn algorithm for credit cards)
                    if rule.custom_validator and not rule.custom_validator(clean_token):
                        continue

                    # Calculate information entropy
                    entropy = calculate_shannon_entropy(clean_token)
                    if rule.min_entropy and entropy < rule.min_entropy:
                        continue

                    seen_matches.add(dedup_key)

                    # Extract context snippet (the line itself with surrounding padding)
                    col_start = max(0, m.start() - 25)
                    col_end = min(len(line), m.end() + 25)
                    snippet = line[col_start:col_end].strip()

                    masked = mask_secret(clean_token)

                    findings.append(
                        SecretFinding(
                            rule_name=rule.name,
                            category=rule.category,
                            severity=rule.severity,
                            source_url=source_url,
                            raw_secret=clean_token,
                            masked_secret=masked,
                            entropy=round(entropy, 2),
                            line_number=line_idx,
                            context_snippet=snippet,
                            description=rule.description,
                            remediation=rule.remediation,
                            cwe_id=rule.cwe_id,
                        )
                    )

        return findings

    async def _fetch_and_scan_url(
        self,
        client: httpx.AsyncClient,
        url: str,
        semaphore: asyncio.Semaphore,
    ) -> list[SecretFinding]:
        """Fetch a single URL asset and scan its response body."""
        async with semaphore:
            try:
                resp = await client.get(url, follow_redirects=True)
                if resp.status_code == 200 and resp.text:
                    return self.scan_text(resp.text, url)
            except Exception as e:
                logger.debug("Failed to retrieve asset for secret scanning at %s: %s", url, e)
            return []

    async def scan_crawl_assets(self, client: httpx.AsyncClient) -> list[SecretFinding]:
        """Scan all URLs and JavaScript script assets discovered during crawling."""
        if not self.crawl_report:
            return []

        urls_to_scan: list[str] = []
        for ep in self.crawl_report.endpoints:
            if ep.url not in urls_to_scan:
                urls_to_scan.append(ep.url)

        semaphore = asyncio.Semaphore(self.concurrency)
        tasks = [self._fetch_and_scan_url(client, u, semaphore) for u in urls_to_scan[:50]]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        findings: list[SecretFinding] = []
        for res in results:
            if isinstance(res, list):
                findings.extend(res)

        return findings

    async def run(self) -> SecretScanReport:
        """Execute the secret and credential discovery pipeline."""
        start_time = time.perf_counter()
        findings: list[SecretFinding] = []
        total_scanned = 0

        # Case 1: Local file path
        p = Path(self.target)
        if p.is_file():
            try:
                content = p.read_text(encoding="utf-8", errors="ignore")
                findings = self.scan_text(content, str(p.resolve()))
                total_scanned = 1

                # Optional Live Verification for local file findings
                if self.verify and findings:
                    registry = self.verifier_registry or get_default_registry()
                    verify_client = create_http_client(
                        timeout=self.timeout,
                        proxy=self.proxy,
                        http2=self.http2,
                        transport=self.transport,
                    )
                    async with verify_client:
                        findings = await registry.verify_findings_batch(
                            findings,
                            concurrency=self.concurrency,
                            client=verify_client,
                        )
            except Exception as e:
                logger.error("Error reading local file %s: %s", p, e)
            elapsed = time.perf_counter() - start_time
            return SecretScanReport(
                target=self.target,
                total_scanned_items=total_scanned,
                findings=findings,
                duration_seconds=round(elapsed, 2),
            )

        # Case 2: Remote URL or Crawl Assets
        client = create_http_client(
            timeout=self.timeout,
            proxy=self.proxy,
            http2=self.http2,
            headers=self.headers,
            cookies=self.cookies,
            max_retries=self.retries,
            transport=self.transport,
        )

        clean_target = (
            self.target
            if self.target.startswith(("http://", "https://"))
            else f"https://{self.target}"
        )

        async with client:
            semaphore = asyncio.Semaphore(self.concurrency)

            # Scan the primary target URL
            primary_findings = await self._fetch_and_scan_url(client, clean_target, semaphore)
            findings.extend(primary_findings)
            total_scanned += 1

            # If crawl report assets exist, scan all discovered endpoints
            if self.crawl_report:
                crawl_findings = await self.scan_crawl_assets(client)
                findings.extend(crawl_findings)
                total_scanned += len(self.crawl_report.endpoints)

        # Deduplicate findings by raw_secret and source_url
        unique_findings: list[SecretFinding] = []
        seen = set()
        for f in findings:
            key = (f.rule_name, f.raw_secret, f.source_url)
            if key not in seen:
                seen.add(key)
                unique_findings.append(f)

        # Optional Live Verification for discovered remote findings
        if self.verify and unique_findings:
            registry = self.verifier_registry or get_default_registry()
            verify_client = create_http_client(
                timeout=self.timeout,
                proxy=self.proxy,
                http2=self.http2,
                transport=self.transport,
            )
            async with verify_client:
                unique_findings = await registry.verify_findings_batch(
                    unique_findings,
                    concurrency=self.concurrency,
                    client=verify_client,
                )

        elapsed = time.perf_counter() - start_time
        return SecretScanReport(
            target=self.target,
            total_scanned_items=total_scanned,
            findings=unique_findings,
            duration_seconds=round(elapsed, 2),
        )

    async def scan(self) -> SecretScanReport:
        """Alias for run() for compatibility across CLI commands."""
        return await self.run()
