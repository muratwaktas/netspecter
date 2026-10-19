"""
NetSpecter Asynchronous Template Execution Engine (DSL Engine v2).
Executes declarative YAML security rules, interpolates contextual variables,
evaluates multi-step HTTP flows, integrates with live OOB callback listeners,
evaluates response matchers/extractors, and generates structured vulnerability reports.
"""

from __future__ import annotations

import ast
import asyncio
import base64
import hashlib
import html
import logging
import re
import secrets
import string
import urllib.parse
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

import httpx

from netspecter.core.http import create_http_client
from netspecter.oob.engine import AsyncOobEngine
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


def interpolate_variables(
    template_str: str,
    base_url: str,
    custom_context: dict[str, str] | None = None,
    oast_host: str | None = None,
) -> str:
    """
    Substitute contextual target and runtime variables in template strings.

    Supported placeholders:
      - {{BaseURL}}: Target base URL without trailing slash (e.g. 'https://target.com/api')
      - {{RootURL}}: Scheme + host[:port] (e.g. 'https://target.com:8443')
      - {{Hostname}}: Host with port if non-default (e.g. 'target.com:8443')
      - {{Host}}: Host without port (e.g. 'target.com')
      - {{Port}}: Target port number (e.g. '443')
      - {{Scheme}}: Target scheme ('http' or 'https')
      - {{Path}}: Target URL path (e.g. '/api')
      - {{randstr}}: Random 8-character lowercase alphanumeric token
      - {{interactsh-url}}: Real or simulated Out-Of-Band (OAST) callback hostname
    """
    clean_base = base_url.rstrip("/")
    parsed = urlparse(clean_base)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or clean_base
    port = str(parsed.port) if parsed.port else ("443" if scheme == "https" else "80")
    hostname = parsed.netloc or host
    root_url = f"{scheme}://{hostname}"
    path = parsed.path or ""

    rand_token = secrets.token_hex(4)
    effective_oast = oast_host or f"ns-{rand_token}.oast.local"

    replacements: dict[str, str] = {
        "{{BaseURL}}": clean_base,
        "{{RootURL}}": root_url,
        "{{Hostname}}": hostname,
        "{{Host}}": host,
        "{{Port}}": port,
        "{{Scheme}}": scheme,
        "{{Path}}": path,
        "{{randstr}}": rand_token,
        "{{interactsh-url}}": effective_oast,
    }

    result = template_str
    for key, val in replacements.items():
        result = result.replace(key, val)

    # Custom context variable interpolation (multi-step extracted variables)
    if custom_context:
        for k, v in custom_context.items():
            result = result.replace(f"{{{{{k}}}}}", str(v))
            result = result.replace(f"§{k}§", str(v))

    # Dynamic rand_text_alphanumeric(N) replacement
    def _replace_rand(match: re.Match[str]) -> str:
        length = int(match.group(1)) if match.group(1) else 8
        alphabet = string.ascii_lowercase + string.digits
        return "".join(secrets.choice(alphabet) for _ in range(length))

    result = re.sub(r"\{\{rand_text_alphanumeric\((\d+)\)\}\}", _replace_rand, result)
    result = re.sub(r"\{\{rand_base\((\d+)\)\}\}", _replace_rand, result)

    return result


def parse_raw_http_request(
    raw_text: str,
    base_url: str,
    custom_context: dict[str, str] | None = None,
    oast_host: str | None = None,
) -> tuple[str, str, dict[str, str], str | None]:
    """
    Parses a multiline raw HTTP request definition into (method, url, headers, body).
    Supports raw request format standard in Nuclei templates.
    """
    interpolated = interpolate_variables(
        raw_text.strip(),
        base_url,
        custom_context=custom_context,
        oast_host=oast_host,
    )
    parts = re.split(r"\r?\n\r?\n", interpolated, maxsplit=1)
    headers_part = parts[0]
    body_part = parts[1] if len(parts) > 1 else None

    lines = [line.strip() for line in headers_part.splitlines() if line.strip()]
    if not lines:
        return "GET", base_url, {}, None

    # Parse request line: METHOD /path HTTP/1.1
    req_line = lines[0]
    match = re.match(r"^([A-Z]+)\s+([^\s]+)(?:\s+HTTP/[\d\.]+)?$", req_line, re.IGNORECASE)
    if match:
        method = match.group(1).upper()
        raw_path = match.group(2)
    else:
        method = "GET"
        raw_path = "/"

    # Construct full target URL
    if raw_path.startswith(("http://", "https://")):
        target_url = raw_path
    else:
        clean_path = raw_path if raw_path.startswith("/") else f"/{raw_path}"
        target_url = f"{base_url.rstrip('/')}{clean_path}"

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()

    return method, target_url, headers, body_part


class SafeDslEvaluator:
    """
    Evaluates Nuclei DSL assertions safely using an AST visitor against HTTP responses.
    Does NOT use eval(); strictly evaluates boolean conditions, comparisons, and built-in helpers.
    """

    ALLOWED_FUNCTIONS: dict[str, Callable[..., Any]] = {
        "contains": lambda h, n: str(n).lower() in str(h).lower(),
        "contains_case": lambda h, n: str(n) in str(h),
        "regex": lambda p, t: bool(re.search(str(p), str(t), re.IGNORECASE)),
        "len": lambda s: len(s) if s is not None else 0,
        "to_lower": lambda s: str(s).lower(),
        "to_upper": lambda s: str(s).upper(),
        "trim": lambda s: str(s).strip(),
        "base64": lambda s: base64.b64encode(str(s).encode()).decode(),
        "base64_decode": lambda s: base64.b64decode(str(s).encode()).decode(
            "utf-8", errors="ignore"
        ),
        "md5": lambda s: hashlib.md5(str(s).encode()).hexdigest(),
        "sha1": lambda s: hashlib.sha1(str(s).encode()).hexdigest(),
        "sha256": lambda s: hashlib.sha256(str(s).encode()).hexdigest(),
        "url_encode": lambda s: urllib.parse.quote(str(s)),
        "url_decode": lambda s: urllib.parse.unquote(str(s)),
        "hex_encode": lambda s: str(s).encode().hex(),
        "hex_decode": lambda s: bytes.fromhex(str(s)).decode("latin-1", errors="ignore"),
        "html_escape": lambda s: html.escape(str(s)),
        "html_unescape": lambda s: html.unescape(str(s)),
        "starts_with": lambda s, p: str(s).startswith(str(p)),
        "ends_with": lambda s, p: str(s).endswith(str(p)),
    }

    @classmethod
    def evaluate(cls, expression: str, response: httpx.Response) -> bool:
        """
        Evaluate a single DSL string against an HTTP response.
        Example: status_code == 200 && contains(body, 'root:x:0:0:')
        """
        if not expression or not expression.strip():
            return False

        header_text = "\r\n".join(f"{k}: {v}" for k, v in response.headers.items())
        context: dict[str, Any] = {
            "status_code": response.status_code,
            "status": response.status_code,
            "body": response.text,
            "header": header_text,
            "all_headers": header_text,
            "response": f"HTTP/1.1 {response.status_code}\r\n{header_text}\r\n\r\n{response.text}",
            **cls.ALLOWED_FUNCTIONS,
        }

        # Normalize Nuclei DSL syntax to Python logical operators
        norm_expr = expression.strip()
        norm_expr = re.sub(r"&&", " and ", norm_expr)
        norm_expr = re.sub(r"\|\|", " or ", norm_expr)
        norm_expr = re.sub(r"!(?!=)", " not ", norm_expr)
        norm_expr = norm_expr.strip()

        try:
            tree = ast.parse(norm_expr, mode="eval")
            return bool(cls._eval_node(tree.body, context))
        except Exception as e:
            logger.debug(f"DSL evaluation failed for '{expression}': {e}")
            return False

    @classmethod
    def _eval_node(cls, node: ast.AST, context: dict[str, Any]) -> Any:
        """Recursive AST evaluator for safe expressions."""
        if isinstance(node, ast.Constant):
            return node.value

        if isinstance(node, ast.Name):
            if node.id in context:
                return context[node.id]
            raise ValueError(f"Unknown variable in DSL: {node.id}")

        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return not cls._eval_node(node.operand, context)

        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                return all(cls._eval_node(val, context) for val in node.values)
            if isinstance(node.op, ast.Or):
                return any(cls._eval_node(val, context) for val in node.values)

        if isinstance(node, ast.Compare):
            left = cls._eval_node(node.left, context)
            for op, comparator in zip(node.ops, node.comparators, strict=False):
                right = cls._eval_node(comparator, context)
                if isinstance(op, ast.Eq) and not (left == right):
                    return False
                if isinstance(op, ast.NotEq) and not (left != right):
                    return False
                if isinstance(op, ast.Lt) and not (left < right):
                    return False
                if isinstance(op, ast.LtE) and not (left <= right):
                    return False
                if isinstance(op, ast.Gt) and not (left > right):
                    return False
                if isinstance(op, ast.GtE) and not (left >= right):
                    return False
                if isinstance(op, ast.In) and left not in right:
                    return False
                if isinstance(op, ast.NotIn) and not (left not in right):
                    return False
                left = right
            return True

        if isinstance(node, ast.Call):
            func_name = node.func.id if isinstance(node.func, ast.Name) else ""
            if func_name in cls.ALLOWED_FUNCTIONS:
                func = cls.ALLOWED_FUNCTIONS[func_name]
                args = [cls._eval_node(a, context) for a in node.args]
                return func(*args)
            raise ValueError(f"Disallowed or unknown function call in DSL: {func_name}")

        raise ValueError(f"Unsupported expression construct: {type(node)}")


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
        oob_engine: AsyncOobEngine | None = None,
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
        self.oob_engine = oob_engine

    async def _extract_part_async(
        self,
        response: httpx.Response,
        part: MatcherPart,
        oob_token: str | None = None,
    ) -> str:
        """Extract target component from HTTP response or live OOB callback."""
        if part == MatcherPart.BODY:
            return response.text
        if part in (MatcherPart.HEADER, MatcherPart.ALL_HEADERS):
            return "\r\n".join(f"{k}: {v}" for k, v in response.headers.items())
        if part == MatcherPart.STATUS:
            return str(response.status_code)
        if part == MatcherPart.RESPONSE:
            header_str = "\r\n".join(f"{k}: {v}" for k, v in response.headers.items())
            return f"HTTP/1.1 {response.status_code}\r\n{header_str}\r\n\r\n{response.text}"
        if part in (MatcherPart.INTERACTSH_PROTOCOL, MatcherPart.INTERACTSH_REQUEST):
            if self.oob_engine and oob_token:
                finding = await self.oob_engine.wait_for_interaction(token=oob_token, timeout=2.5)
                if finding:
                    if part == MatcherPart.INTERACTSH_PROTOCOL:
                        return finding.interaction.protocol
                    return finding.interaction.http_raw_request or finding.interaction.protocol

            # Fallback to response headers & text
            header_str = "\r\n".join(f"{k}: {v}" for k, v in response.headers.items())
            return f"{header_str}\r\n\r\n{response.text}"
        return response.text

    async def _evaluate_matcher(
        self,
        response: httpx.Response,
        matcher: Matcher,
        oob_token: str | None = None,
    ) -> tuple[bool, list[str]]:
        """
        Evaluate an individual Matcher assertion against HTTP response or OOB callback.
        Returns: Tuple of (is_matched, list_of_matched_indicators)
        """
        part_content = await self._extract_part_async(response, matcher.part, oob_token=oob_token)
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
            found_patterns: list[str] = []
            for pattern_str in matcher.regex:
                flags = 0 if matcher.case_sensitive else re.IGNORECASE
                try:
                    if re.search(pattern_str, part_content, flags):
                        found_patterns.append(pattern_str)
                except re.error as reg_err:
                    logger.warning(f"Invalid matcher regex '{pattern_str}': {reg_err}")

            if matcher.condition == MatcherCondition.AND:
                is_match = len(found_patterns) == len(matcher.regex) and len(matcher.regex) > 0
            else:
                is_match = len(found_patterns) > 0

            if is_match:
                matched_indicators.extend(found_patterns)

        elif matcher.type == MatcherType.DSL:
            dsl_results: list[bool] = []
            for expr in matcher.dsl:
                matched_dsl = SafeDslEvaluator.evaluate(expr, response)
                dsl_results.append(matched_dsl)
                if matched_dsl:
                    matched_indicators.append(f"dsl({expr})")

            if matcher.condition == MatcherCondition.AND:
                is_match = all(dsl_results) and len(dsl_results) > 0
            else:
                is_match = any(dsl_results)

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
            # Synchronous body/header part lookup
            if ext.part == MatcherPart.BODY:
                part_content = response.text
            elif ext.part in (MatcherPart.HEADER, MatcherPart.ALL_HEADERS):
                part_content = "\r\n".join(f"{k}: {v}" for k, v in response.headers.items())
            else:
                part_content = response.text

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
                    key = ext.export_as or ext.name
                    extracted[key] = values[:5]

        return extracted

    async def _execute_step(
        self,
        client: httpx.AsyncClient,
        step: HttpRequestStep,
        step_index: int,
        template: SecurityTemplate,
        step_context: dict[str, str],
        oob_token: str | None = None,
        oob_host: str | None = None,
    ) -> list[TemplateMatch]:
        """Execute a single HTTP step across defined endpoints, supporting variable interpolation and fuzzing."""
        step_matches: list[TemplateMatch] = []

        # Collect execution targets: either raw HTTP requests or configured path endpoints
        requests_to_run: list[tuple[str, str, dict[str, str], str | None]] = []

        if step.raw:
            for raw_req_str in step.raw:
                parsed_method, parsed_url, parsed_headers, parsed_body = parse_raw_http_request(
                    raw_req_str,
                    self.base_url,
                    custom_context=step_context,
                    oast_host=oob_host,
                )
                requests_to_run.append((parsed_method, parsed_url, parsed_headers, parsed_body))
        else:
            paths = step.path or ["/"]
            for path_template in paths:
                if "{{BaseURL}}" in path_template or "{{" in path_template or "§" in path_template:
                    req_url = interpolate_variables(
                        path_template,
                        self.base_url,
                        custom_context=step_context,
                        oast_host=oob_host,
                    )
                else:
                    clean_path = (
                        path_template if path_template.startswith("/") else f"/{path_template}"
                    )
                    req_url = f"{self.base_url}{clean_path}"

                step_headers = {
                    k: interpolate_variables(
                        v, self.base_url, custom_context=step_context, oast_host=oob_host
                    )
                    for k, v in step.headers.items()
                }
                step_body = (
                    interpolate_variables(
                        step.body, self.base_url, custom_context=step_context, oast_host=oob_host
                    )
                    if step.body
                    else None
                )
                requests_to_run.append((step.method.upper(), req_url, step_headers, step_body))

        # Payload Fuzzing Iteration (Sniper Mode)
        final_run_list = list(requests_to_run)
        if step.payloads:
            final_run_list = []
            for p_name, p_values in step.payloads.items():
                marker = f"§{p_name}§"
                alt_marker = f"{{{{{p_name}}}}}"
                for val in p_values:
                    for meth, u, h, b in requests_to_run:
                        sub_u = u.replace(marker, val).replace(alt_marker, val)
                        sub_b = b.replace(marker, val).replace(alt_marker, val) if b else None
                        sub_h = {
                            hk: hv.replace(marker, val).replace(alt_marker, val)
                            for hk, hv in h.items()
                        }
                        final_run_list.append((meth, sub_u, sub_h, sub_b))

        for method, req_url, headers, body in final_run_list:
            if self.rate_limit_delay > 0:
                await asyncio.sleep(self.rate_limit_delay)

            try:
                response = await client.request(
                    method=method,
                    url=req_url,
                    headers=headers if headers else None,
                    content=body.encode("utf-8") if body else None,
                    follow_redirects=step.follow_redirects,
                )
            except Exception as req_err:
                logger.debug(f"Template [{template.id}] request failed for {req_url}: {req_err}")
                continue

            # Evaluate matchers
            if not step.matchers:
                if response.status_code == 200:
                    extractions = self._evaluate_extractors(response, step.extractors)
                    for ek, ev in extractions.items():
                        if ev:
                            step_context[ek] = ev[0]

                    if not step.internal:
                        step_matches.append(
                            TemplateMatch(
                                template_id=template.id,
                                template_name=template.info.name,
                                severity=template.info.severity,
                                matched_url=req_url,
                                matched_part="status",
                                matched_data=["status=200"],
                                extracted_data=extractions,
                                step_index=step_index,
                            )
                        )
                continue

            all_indicators: list[str] = []
            matcher_results: list[bool] = []

            for matcher in step.matchers:
                matched, indicators = await self._evaluate_matcher(
                    response, matcher, oob_token=oob_token
                )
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
                for ek, ev in extractions.items():
                    if ev:
                        step_context[ek] = ev[0]
                        logger.debug("extracted_step_context key=%s val=%s", ek, ev[0])

                if not step.internal:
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
        """Execute all steps within a single template within concurrency constraints."""
        async with semaphore:
            template_matches: list[TemplateMatch] = []
            step_context: dict[str, str] = {}

            # Generate real OOB callback token if OOB engine is attached
            oob_token: str | None = None
            oob_host: str | None = None
            if self.oob_engine:
                clean_tid = re.sub(r"[^a-z0-9]", "", template.id.lower())[:6] or "tmpl"
                oob_token = self.oob_engine.generate_token(prefix=clean_tid)
                oob_host = self.oob_engine.get_callback_host(oob_token)
                step_context["interactsh-url"] = oob_host
                step_context["oob-token"] = oob_token

            for idx, step in enumerate(template.http):
                step_matches = await self._execute_step(
                    client,
                    step,
                    idx,
                    template,
                    step_context,
                    oob_token=oob_token,
                    oob_host=oob_host,
                )
                template_matches.extend(step_matches)

                # If step matched and template or step indicates early termination
                if step_matches and step.stop_at_first_match:
                    break

            return template_matches

    async def run(self) -> TemplateExecutionReport:
        """
        Execute all loaded templates asynchronously against target URL.

        Returns:
            TemplateExecutionReport containing matches, converted WebFindings, and timings.
        """
        start_time = datetime.now(UTC)
        start_perf = asyncio.get_event_loop().time()

        report = TemplateExecutionReport(
            target_url=self.base_url,
            templates_loaded=len(self.templates),
            start_time=start_time,
        )

        if not self.templates:
            report.end_time = datetime.now(UTC)
            return report

        semaphore = asyncio.Semaphore(self.concurrency)

        # Create or reuse HTTP client
        if self.transport:
            client = httpx.AsyncClient(
                transport=self.transport,
                timeout=self.timeout,
                verify=False,
            )
        else:
            client = create_http_client(
                timeout=self.timeout,
                headers=self.headers,
                cookies=self.cookies,
                proxy=self.proxy,
                http2=self.http2,
                max_retries=self.retries,
            )

        async with client:
            tasks = [self._execute_template(client, tmpl, semaphore) for tmpl in self.templates]
            results = await asyncio.gather(*tasks, return_exceptions=True)

        for tmpl, res in zip(self.templates, results, strict=False):
            if isinstance(res, Exception):
                logger.warning(f"Error executing template [{tmpl.id}]: {res}")
                continue
            if isinstance(res, list):
                report.templates_executed += 1
                for match in res:
                    report.matches.append(match)
                    report.findings.append(match.to_web_finding(tmpl))

        end_perf = asyncio.get_event_loop().time()
        report.duration_seconds = round(end_perf - start_perf, 2)
        report.end_time = datetime.now(UTC)

        logger.info(
            f"Template scan complete: {report.templates_executed}/{report.templates_loaded} executed, "
            f"{len(report.matches)} matches found in {report.duration_seconds}s"
        )

        return report
