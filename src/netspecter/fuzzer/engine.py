"""
NetSpecter Asynchronous Active Web Injection & Vulnerability Fuzzer Engine.
Audits query parameters and DOM form fields for SQL Injection (SQLi), Reflected XSS,
Path Traversal (LFI), and Open Redirect vulnerabilities with non-destructive verification.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx

from netspecter.core.http import create_http_client
from netspecter.core.models import CrawlAuditReport, RiskSeverity, WebFinding
from netspecter.fuzzer.models import (
    FuzzReport,
    InjectionTarget,
    InjectionType,
    VulnerabilityProof,
)
from netspecter.fuzzer.signatures import (
    CMDI_PATTERNS,
    CMDI_PAYLOADS,
    LFI_ERROR_PATTERNS,
    LFI_PAYLOADS,
    OPEN_REDIRECT_PAYLOADS,
    SENSITIVE_PARAMETER_KEYWORDS,
    SQL_ERROR_PATTERNS,
    SQLI_PAYLOADS,
    XSS_CANARY_PAYLOADS,
)
from netspecter.waf.mutator import WafPayloadMutator

logger = logging.getLogger("netspecter.fuzzer.engine")


class AsyncFuzzEngine:
    """High-speed asynchronous active vulnerability and injection fuzzer."""

    def __init__(
        self,
        target_url: str,
        crawl_report: CrawlAuditReport | None = None,
        enabled_modules: list[InjectionType] | None = None,
        concurrency: int = 10,
        rate_limit_delay: float = 0.0,
        timeout: float = 8.0,
        headers: list[str] | dict[str, str] | None = None,
        cookies: list[str] | str | dict[str, str] | None = None,
        proxy: str | None = None,
        http2: bool = True,
        retries: int = 2,
        transport: httpx.AsyncBaseTransport | None = None,
        waf_evasion: bool = False,
        waf_profile: str | None = None,
        openapi_spec: dict[str, Any] | str | None = None,
    ) -> None:
        self.target_url = target_url.strip()
        self.crawl_report = crawl_report
        self.enabled_modules = enabled_modules or list(InjectionType)
        self.concurrency = concurrency
        self.rate_limit_delay = rate_limit_delay
        self.timeout = timeout
        self.headers = headers
        self.cookies = cookies
        self.proxy = proxy
        self.http2 = http2
        self.retries = retries
        self.transport = transport
        self.waf_evasion = waf_evasion
        self.waf_profile = waf_profile
        self.openapi_spec = openapi_spec

        self.requests_sent = 0

    def extract_injection_targets(self) -> list[InjectionTarget]:
        """Extract all candidate test parameters from base URL and crawler results."""
        targets: list[InjectionTarget] = []
        seen_signatures: set[str] = set()

        # 1. Parse parameters from primary target_url
        parsed = urlparse(self.target_url)
        if parsed.query:
            query_dict = parse_qs(parsed.query, keep_blank_values=True)
            for param, vals in query_dict.items():
                sig = f"GET:{parsed.path}:{param}"
                if sig not in seen_signatures:
                    seen_signatures.add(sig)
                    targets.append(
                        InjectionTarget(
                            url=self.target_url,
                            method="GET",
                            param_name=param,
                            original_value=vals[0] if vals else "",
                        )
                    )

        # 2. Extract from Crawler report if provided
        if self.crawl_report:
            # Endpoints with query parameters
            for ep in self.crawl_report.endpoints:
                if ep.parameters:
                    ep_parsed = urlparse(ep.url)
                    ep_queries = parse_qs(ep_parsed.query, keep_blank_values=True)
                    for param, vals in ep_queries.items():
                        sig = f"GET:{ep_parsed.path}:{param}"
                        if sig not in seen_signatures:
                            seen_signatures.add(sig)
                            targets.append(
                                InjectionTarget(
                                    url=ep.url,
                                    method="GET",
                                    param_name=param,
                                    original_value=vals[0] if vals else "",
                                )
                            )

            # Forms
            for form in self.crawl_report.forms:
                form_action = form.action_url or self.target_url
                input_dict = {
                    i.name: i.value or "test"
                    for i in form.inputs
                    if i.name and i.input_type not in ("submit", "button", "reset")
                }
                for inp in form.inputs:
                    if not inp.name or inp.input_type in ("submit", "button", "reset"):
                        continue
                    # Skip typical anti-csrf tokens from direct mutation
                    if "csrf" in inp.name.lower() or "token" in inp.name.lower():
                        continue

                    sig = f"{form.method}:{form_action}:{inp.name}"
                    if sig not in seen_signatures:
                        seen_signatures.add(sig)
                        targets.append(
                            InjectionTarget(
                                url=form_action,
                                method=form.method.upper(),
                                param_name=inp.name,
                                original_value=inp.value or "test",
                                is_form=True,
                                form_action=form_action,
                                form_inputs=input_dict,
                            )
                        )

        # 3. Extract from OpenAPI / Swagger specification if provided
        if self.openapi_spec:
            from netspecter.crawler.openapi_parser import OpenApiParser

            parser = OpenApiParser(self.target_url, self.openapi_spec)
            for t in parser.extract_injection_targets():
                sig = f"{t.method}:{t.url}:{t.param_name}"
                if sig not in seen_signatures:
                    seen_signatures.add(sig)
                    targets.append(t)

        return targets

    def _build_fuzzed_request(
        self, target: InjectionTarget, payload: str
    ) -> tuple[str, str, dict[str, str] | None, dict[str, str] | None]:
        """Construct method, url, params, and data with injected payload."""
        if target.is_form and target.method == "POST":
            data = dict(target.form_inputs)
            data[target.param_name] = payload
            return "POST", target.url, None, data

        # GET request parameter injection
        parsed = urlparse(target.url)
        query_dict = parse_qs(parsed.query, keep_blank_values=True)
        # Flatten and replace target parameter
        flat_query = {k: v[0] if v else "" for k, v in query_dict.items()}
        flat_query[target.param_name] = payload

        new_query = urlencode(flat_query)
        fuzzed_url = urlunparse(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                parsed.params,
                new_query,
                parsed.fragment,
            )
        )
        return "GET", fuzzed_url, None, None

    async def _send_probe(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        data: dict[str, str] | None = None,
        follow_redirects: bool = True,
    ) -> httpx.Response | None:
        """Send probe request with rate limiting and counter increment."""
        if self.rate_limit_delay > 0:
            await asyncio.sleep(self.rate_limit_delay)

        self.requests_sent += 1
        try:
            if method == "POST":
                return await client.post(url, data=data, follow_redirects=follow_redirects)
            return await client.get(url, follow_redirects=follow_redirects)
        except Exception as err:
            logger.debug(f"Fuzz probe request error on {url}: {err}")
            return None

    async def _test_sqli(
        self, client: httpx.AsyncClient, target: InjectionTarget
    ) -> VulnerabilityProof | None:
        """Perform non-destructive error-based SQL injection probing."""
        payloads_to_test = list(SQLI_PAYLOADS)
        if self.waf_evasion:
            for p in SQLI_PAYLOADS[:3]:
                payloads_to_test.extend(WafPayloadMutator.mutate_sqli(p, self.waf_profile))

        for payload in payloads_to_test:
            method, url, _, data = self._build_fuzzed_request(target, payload)
            resp = await self._send_probe(client, method, url, data=data)
            if not resp:
                continue

            resp_text = resp.text
            for db_engine, patterns in SQL_ERROR_PATTERNS.items():
                for pat in patterns:
                    m = pat.search(resp_text)
                    if m:
                        matched_snippet = m.group(0)
                        logger.warning(
                            f"SQLi detected on {target.url} parameter '{target.param_name}' ({db_engine})"
                        )
                        return VulnerabilityProof(
                            vuln_type=InjectionType.SQLI,
                            target_url=target.url,
                            parameter=target.param_name,
                            payload_sent=payload,
                            evidence=f"Database error syntax pattern detected: '{matched_snippet}' ({db_engine})",
                            severity=RiskSeverity.CRITICAL,
                            confidence="CONFIRMED",
                            http_method=method,
                            status_code=resp.status_code,
                        )
        return None

    async def _test_xss(
        self, client: httpx.AsyncClient, target: InjectionTarget
    ) -> VulnerabilityProof | None:
        """Perform context-aware reflected XSS canary verification."""
        canaries_to_test = list(XSS_CANARY_PAYLOADS)
        if self.waf_evasion:
            for canary, pattern in XSS_CANARY_PAYLOADS[:2]:
                for mut in WafPayloadMutator.mutate_xss(canary, self.waf_profile):
                    if mut != canary:
                        canaries_to_test.append((mut, pattern))

        for canary, pattern in canaries_to_test:
            method, url, _, data = self._build_fuzzed_request(target, canary)
            resp = await self._send_probe(client, method, url, data=data)
            if not resp:
                continue

            # Ensure response is HTML-renderable
            content_type = resp.headers.get("content-type", "").lower()
            if "json" in content_type or "plain" in content_type:
                continue

            if pattern.search(resp.text):
                logger.warning(
                    f"Reflected XSS detected on {target.url} parameter '{target.param_name}'"
                )
                return VulnerabilityProof(
                    vuln_type=InjectionType.XSS,
                    target_url=target.url,
                    parameter=target.param_name,
                    payload_sent=canary,
                    evidence=f"Unencoded HTML reflection of Canary token '{canary}' in response body",
                    severity=RiskSeverity.HIGH,
                    confidence="HIGH",
                    http_method=method,
                    status_code=resp.status_code,
                )
        return None

    async def _test_lfi(
        self, client: httpx.AsyncClient, target: InjectionTarget
    ) -> VulnerabilityProof | None:
        """Probe parameter for Local File Inclusion and Path Traversal."""
        p_name_lower = target.param_name.lower()
        # Test if parameter matches known file-like names
        is_candidate = any(kw in p_name_lower for kw in SENSITIVE_PARAMETER_KEYWORDS["lfi"])
        if not is_candidate:
            return None

        payloads_to_test = list(LFI_PAYLOADS)
        if self.waf_evasion:
            for p in LFI_PAYLOADS[:3]:
                payloads_to_test.extend(WafPayloadMutator.mutate_lfi(p, self.waf_profile))

        for payload in payloads_to_test:
            method, url, _, data = self._build_fuzzed_request(target, payload)
            resp = await self._send_probe(client, method, url, data=data)
            if not resp:
                continue

            resp_text = resp.text
            for pat in LFI_ERROR_PATTERNS:
                m = pat.search(resp_text)
                if m:
                    logger.warning(
                        f"LFI/Path Traversal detected on {target.url} parameter '{target.param_name}'"
                    )
                    return VulnerabilityProof(
                        vuln_type=InjectionType.LFI,
                        target_url=target.url,
                        parameter=target.param_name,
                        payload_sent=payload,
                        evidence=f"System file content indicator matched: '{m.group(0)}'",
                        severity=RiskSeverity.CRITICAL,
                        confidence="CONFIRMED",
                        http_method=method,
                        status_code=resp.status_code,
                    )
        return None

    async def _test_open_redirect(
        self, client: httpx.AsyncClient, target: InjectionTarget
    ) -> VulnerabilityProof | None:
        """Probe parameter for unvalidated open redirection."""
        p_name_lower = target.param_name.lower()
        is_candidate = any(kw in p_name_lower for kw in SENSITIVE_PARAMETER_KEYWORDS["redirect"])
        if not is_candidate:
            return None

        for payload in OPEN_REDIRECT_PAYLOADS:
            method, url, _, data = self._build_fuzzed_request(target, payload)
            # follow_redirects MUST be False to inspect 3xx Location headers
            resp = await self._send_probe(client, method, url, data=data, follow_redirects=False)
            if not resp:
                continue

            if resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("location", "")
                if "example.com" in location:
                    logger.warning(
                        f"Open Redirect detected on {target.url} parameter '{target.param_name}'"
                    )
                    return VulnerabilityProof(
                        vuln_type=InjectionType.OPEN_REDIRECT,
                        target_url=target.url,
                        parameter=target.param_name,
                        payload_sent=payload,
                        evidence=f"HTTP {resp.status_code} redirect Location header reflected external domain: '{location}'",
                        severity=RiskSeverity.MEDIUM,
                        confidence="CONFIRMED",
                        http_method=method,
                        status_code=resp.status_code,
                    )
        return None

    async def _test_cmdi(
        self, client: httpx.AsyncClient, target: InjectionTarget
    ) -> VulnerabilityProof | None:
        """Probe parameter for OS Command Injection."""
        p_name_lower = target.param_name.lower()
        is_candidate = any(kw in p_name_lower for kw in SENSITIVE_PARAMETER_KEYWORDS["cmdi"])
        if not is_candidate:
            return None

        for payload in CMDI_PAYLOADS:
            method, url, _, data = self._build_fuzzed_request(target, payload)
            resp = await self._send_probe(client, method, url, data=data)
            if not resp:
                continue

            resp_text = resp.text
            for pat in CMDI_PATTERNS:
                m = pat.search(resp_text)
                if m:
                    logger.warning(
                        f"CMDi detected on {target.url} parameter '{target.param_name}'"
                    )
                    return VulnerabilityProof(
                        vuln_type=InjectionType.CMDI,
                        target_url=target.url,
                        parameter=target.param_name,
                        payload_sent=payload,
                        evidence=f"OS shell execution indicator matched: '{m.group(0)}'",
                        severity=RiskSeverity.CRITICAL,
                        confidence="CONFIRMED",
                        http_method=method,
                        status_code=resp.status_code,
                    )
        return None

    async def _audit_target_parameter(
        self,
        client: httpx.AsyncClient,
        target: InjectionTarget,
        semaphore: asyncio.Semaphore,
    ) -> list[VulnerabilityProof]:
        """Audit an individual parameter across all enabled injection modules."""
        async with semaphore:
            proofs: list[VulnerabilityProof] = []

            # 1. SQL Injection
            if InjectionType.SQLI in self.enabled_modules:
                sqli_proof = await self._test_sqli(client, target)
                if sqli_proof:
                    proofs.append(sqli_proof)

            # 2. Reflected XSS
            if InjectionType.XSS in self.enabled_modules:
                xss_proof = await self._test_xss(client, target)
                if xss_proof:
                    proofs.append(xss_proof)

            # 3. Path Traversal / LFI
            if InjectionType.LFI in self.enabled_modules:
                lfi_proof = await self._test_lfi(client, target)
                if lfi_proof:
                    proofs.append(lfi_proof)

            # 4. OS Command Injection (CMDi)
            if InjectionType.CMDI in self.enabled_modules:
                cmdi_proof = await self._test_cmdi(client, target)
                if cmdi_proof:
                    proofs.append(cmdi_proof)

            # 5. Open Redirect
            if InjectionType.OPEN_REDIRECT in self.enabled_modules:
                redir_proof = await self._test_open_redirect(client, target)
                if redir_proof:
                    proofs.append(redir_proof)

            return proofs

    async def run(self) -> FuzzReport:
        """
        Execute active fuzzing assessment across all identified parameters.

        Returns:
            FuzzReport containing corroborating proofs and WebFinding objects.
        """
        start_time = time.perf_counter()
        targets = self.extract_injection_targets()

        vulnerabilities: list[VulnerabilityProof] = []
        findings: list[WebFinding] = []

        if not targets:
            logger.info("No query parameters or forms identified for active fuzzing.")
            return FuzzReport(
                target=self.target_url,
                parameters_tested=0,
                requests_sent=0,
                vulnerabilities_found=[],
                duration_seconds=0.0,
                findings=[],
            )

        semaphore = asyncio.Semaphore(self.concurrency)
        effective_headers = self.headers
        if self.waf_evasion:
            base_dict = self.headers if isinstance(self.headers, dict) else {}
            effective_headers = WafPayloadMutator.generate_bypass_headers(base_dict, self.waf_profile)

        client = create_http_client(
            timeout=self.timeout,
            proxy=self.proxy,
            http2=self.http2,
            headers=effective_headers,
            cookies=self.cookies,
            max_retries=self.retries,
            transport=self.transport,
        )

        async with client:
            tasks = [
                asyncio.create_task(self._audit_target_parameter(client, tgt, semaphore))
                for tgt in targets
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)

            for res in results:
                if isinstance(res, list):
                    for proof in res:
                        vulnerabilities.append(proof)
                        findings.append(proof.to_web_finding())
                elif isinstance(res, Exception):
                    logger.debug(f"Parameter audit exception: {res}")

        duration = round(time.perf_counter() - start_time, 2)

        return FuzzReport(
            target=self.target_url,
            parameters_tested=len(targets),
            requests_sent=self.requests_sent,
            vulnerabilities_found=vulnerabilities,
            duration_seconds=duration,
            findings=findings,
        )
