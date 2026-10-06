"""
NetSpecter Asynchronous Template Execution Engine.
Executes declarative YAML security rules, interpolates contextual variables,
evaluates response matchers/extractors, and generates structured vulnerability reports.
"""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import UTC, datetime
from urllib.parse import urlparse

import httpx

from netspecter.core.http import create_http_client
from netspecter.core.models import WebFinding
from netspecter.templates.models import (
    Extractor,
    ExtractorType,
    HttpRequestStep,
    Matcher,
    MatcherCondition,
    MatcherPart,
    MatcherType,
    SecurityTemplate,
    TemplateExecutionReport,
    TemplateMatch,
)

logger = logging.getLogger("netspecter.templates.runner")


def interpolate_variables(template_str: str, base_url: str) -> str:
    """
    Substitute contextual target variables in template strings.

    Supported placeholders:
      - {{BaseURL}}: Target base URL without trailing slash (e.g. 'https://target.com/api')
      - {{RootURL}}: Scheme + host[:port] (e.g. 'https://target.com:8443')
      - {{Hostname}}: Host with port if non-default (e.g. 'target.com:8443')
      - {{Host}}: Host without port (e.g. 'target.com')
      - {{Port}}: Target port number (e.g. '443')
      - {{Scheme}}: Target scheme ('http' or 'https')
      - {{Path}}: Target URL path (e.g. '/api')
    """
    clean_base = base_url.rstrip("/")
    parsed = urlparse(clean_base)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or clean_base
    port = str(parsed.port) if parsed.port else ("443" if scheme == "https" else "80")
    hostname = parsed.netloc or host
    root_url = f"{scheme}://{hostname}"
    path = parsed.path or ""

    replacements = {
        "{{BaseURL}}": clean_base,
        "{{RootURL}}": root_url,
        "{{Hostname}}": hostname,
        "{{Host}}": host,
        "{{Port}}": port,
        "{{Scheme}}": scheme,
        "{{Path}}": path,
    }

    result = template_str
    for key, val in replacements.items():
        result = result.replace(key, val)

    return result


class TemplateEngine:
    """High-speed asynchronous evaluation engine for YAML security audit templates."""

    def __init__(
        self,
        base_url: str,
        templates: list[SecurityTemplate],
        concurrency: int = 10,
        rate_limit_delay: float = 0.0,
        timeout: float = 10.0,
        headers: list[str] | dict[str, str] | None = None,
        cookies: list[str] | str | dict[str, str] | None = None,
        proxy: str | None = None,
        http2: bool = True,
        retries: int = 2,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.strip().rstrip("/")
        if not self.base_url.startswith(("http://", "https://")):
            self.base_url = f"https://{self.base_url}"

        self.templates = templates
        self.concurrency = concurrency
        self.rate_limit_delay = rate_limit_delay
        self.timeout = timeout
        self.headers = headers
        self.cookies = cookies
        self.proxy = proxy
        self.http2 = http2
        self.retries = retries
        self.transport = transport

    def _extract_part(self, response: httpx.Response, part: MatcherPart) -> str:
        """Extract target component from HTTP response for matching or extracting."""
        if part == MatcherPart.BODY:
            return response.text
        if part in (MatcherPart.HEADER, MatcherPart.ALL_HEADERS):
            return "\r\n".join(f"{k}: {v}" for k, v in response.headers.items())
        if part == MatcherPart.STATUS:
            return str(response.status_code)
        if part == MatcherPart.RESPONSE:
            header_str = "\r\n".join(f"{k}: {v}" for k, v in response.headers.items())
            return f"HTTP/1.1 {response.status_code}\r\n{header_str}\r\n\r\n{response.text}"
        return response.text

    def _evaluate_matcher(
        self, response: httpx.Response, matcher: Matcher
    ) -> tuple[bool, list[str]]:
        """
        Evaluate an individual Matcher assertion against the HTTP response.

        Returns:
            Tuple of (is_matched, list_of_matched_indicators)
        """
        part_content = self._extract_part(response, matcher.part)
        matched_indicators: list[str] = []
        is_match = False

        if matcher.type == MatcherType.STATUS:
            is_match = response.status_code in matcher.status
            if is_match:
                matched_indicators.append(f"status={response.status_code}")

        elif matcher.type == MatcherType.WORD:
            search_content = part_content if matcher.case_sensitive else part_content.lower()
            words = matcher.words if matcher.case_sensitive else [w.lower() for w in matcher.words]

            found_words = [w for w in words if w in search_content]

            if matcher.condition == MatcherCondition.AND:
                is_match = len(found_words) == len(words) and len(words) > 0
            else:
                is_match = len(found_words) > 0

            if is_match:
                matched_indicators.extend(found_words)

        elif matcher.type == MatcherType.REGEX:
            flags = 0 if matcher.case_sensitive else re.IGNORECASE
            found_patterns: list[str] = []

            for pattern_str in matcher.regex:
                try:
                    pattern = re.compile(pattern_str, flags)
                    m = pattern.search(part_content)
                    if m:
                        found_patterns.append(pattern_str)
                except re.error as reg_err:
                    logger.warning(f"Invalid regex pattern '{pattern_str}': {reg_err}")

            if matcher.condition == MatcherCondition.AND:
                is_match = len(found_patterns) == len(matcher.regex) and len(matcher.regex) > 0
            else:
                is_match = len(found_patterns) > 0

            if is_match:
                matched_indicators.extend(found_patterns)

        if matcher.negative:
            is_match = not is_match
            if is_match and not matched_indicators:
                matched_indicators.append(f"negative({matcher.type.value})")

        return is_match, matched_indicators

    def _evaluate_extractors(
        self, response: httpx.Response, extractors: list[Extractor]
    ) -> dict[str, list[str]]:
        """Run response extractors to grab tokens, hashes, or versions."""
        extracted: dict[str, list[str]] = {}

        for ext in extractors:
            part_content = self._extract_part(response, ext.part)
            if ext.type == ExtractorType.REGEX:
                values: list[str] = []
                for pattern_str in ext.regex:
                    try:
                        matches = re.finditer(pattern_str, part_content)
                        for m in matches:
                            if m.groups() and len(m.groups()) >= ext.group:
                                val = m.group(ext.group)
                                if val:
                                    values.append(val)
                            else:
                                values.append(m.group(0))
                    except re.error as reg_err:
                        logger.warning(f"Invalid extractor regex '{pattern_str}': {reg_err}")

                if values:
                    extracted[ext.name] = values[:5]  # Limit to 5 extractions

        return extracted

    async def _execute_step(
        self,
        client: httpx.AsyncClient,
        step: HttpRequestStep,
        step_index: int,
        template: SecurityTemplate,
    ) -> list[TemplateMatch]:
        """Execute a single HTTP step across its defined paths and check matchers."""
        step_matches: list[TemplateMatch] = []

        # Resolve paths
        paths = step.path or ["/"]

        for path_template in paths:
            if "{{BaseURL}}" in path_template or "{{" in path_template:
                req_url = interpolate_variables(path_template, self.base_url)
            else:
                clean_path = path_template if path_template.startswith("/") else f"/{path_template}"
                req_url = f"{self.base_url}{clean_path}"

            # Prepare step headers & body
            step_headers = {
                k: interpolate_variables(v, self.base_url) for k, v in step.headers.items()
            }
            step_body = interpolate_variables(step.body, self.base_url) if step.body else None

            if self.rate_limit_delay > 0:
                await asyncio.sleep(self.rate_limit_delay)

            try:
                response = await client.request(
                    method=step.method.upper(),
                    url=req_url,
                    headers=step_headers if step_headers else None,
                    content=step_body.encode("utf-8") if step_body else None,
                    follow_redirects=step.follow_redirects,
                )
            except Exception as req_err:
                logger.debug(f"Template [{template.id}] request failed for {req_url}: {req_err}")
                continue

            # Evaluate matchers
            if not step.matchers:
                # If no matchers are defined, default to 200 OK assertion
                if response.status_code == 200:
                    step_matches.append(
                        TemplateMatch(
                            template_id=template.id,
                            template_name=template.info.name,
                            severity=template.info.severity,
                            matched_url=req_url,
                            matched_part="status",
                            matched_data=["status=200"],
                            step_index=step_index,
                        )
                    )
                continue

            all_indicators: list[str] = []
            matcher_results: list[bool] = []

            for matcher in step.matchers:
                matched, indicators = self._evaluate_matcher(response, matcher)
                matcher_results.append(matched)
                if matched and indicators:
                    all_indicators.extend(indicators)

            # Aggregate matchers based on matchers_condition
            if step.matchers_condition == MatcherCondition.AND:
                step_passed = all(matcher_results) and len(matcher_results) > 0
            else:
                step_passed = any(matcher_results)

            if step_passed:
                extractions = self._evaluate_extractors(response, step.extractors)
                match = TemplateMatch(
                    template_id=template.id,
                    template_name=template.info.name,
                    severity=template.info.severity,
                    matched_url=req_url,
                    matched_part=step.matchers[0].part.value if step.matchers else "response",
                    matched_data=list(set(all_indicators)),
                    extracted_data=extractions,
                    step_index=step_index,
                )
                step_matches.append(match)
                logger.info(
                    f"Template match found: [{template.id}] on {req_url} (Severity: {template.info.severity})"
                )

                if step.stop_at_first_match:
                    break

        return step_matches

    async def _execute_template(
        self,
        client: httpx.AsyncClient,
        template: SecurityTemplate,
        semaphore: asyncio.Semaphore,
    ) -> list[TemplateMatch]:
        """Execute a single security template under semaphore concurrency control."""
        async with semaphore:
            template_matches: list[TemplateMatch] = []
            for idx, step in enumerate(template.http):
                step_matches = await self._execute_step(client, step, idx, template)
                if step_matches:
                    template_matches.extend(step_matches)
                    # If this step triggered a finding, proceed or stop
            return template_matches

    async def run(self) -> TemplateExecutionReport:
        """
        Execute all loaded templates concurrently against the target base URL.

        Returns:
            TemplateExecutionReport containing matches, duration, and WebFindings.
        """
        start_time = datetime.now(UTC)
        semaphore = asyncio.Semaphore(self.concurrency)
        all_matches: list[TemplateMatch] = []
        findings: list[WebFinding] = []

        client = create_http_client(
            timeout=self.timeout,
            proxy=self.proxy,
            http2=self.http2,
            headers=self.headers,
            cookies=self.cookies,
            max_retries=self.retries,
            transport=self.transport,
        )

        template_lookup = {t.id: t for t in self.templates}

        async with client:
            tasks = [
                asyncio.create_task(self._execute_template(client, tmpl, semaphore))
                for tmpl in self.templates
            ]

            results = await asyncio.gather(*tasks, return_exceptions=True)

            for res in results:
                if isinstance(res, list):
                    for match in res:
                        all_matches.append(match)
                        tmpl = template_lookup.get(match.template_id)
                        if tmpl:
                            findings.append(match.to_web_finding(tmpl))
                elif isinstance(res, Exception):
                    logger.debug(f"Template execution encountered exception: {res}")

        end_time = datetime.now(UTC)
        duration = max(0.001, (end_time - start_time).total_seconds())

        return TemplateExecutionReport(
            target_url=self.base_url,
            templates_loaded=len(self.templates),
            templates_executed=len(self.templates),
            matches=all_matches,
            duration_seconds=round(duration, 3),
            findings=findings,
            start_time=start_time,
            end_time=end_time,
        )
