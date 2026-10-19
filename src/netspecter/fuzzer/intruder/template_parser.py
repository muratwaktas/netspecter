"""
NetSpecter Intruder Request Template Parser.
Parses raw HTTP requests or URL templates containing position delimiters (§payload§),
extracts injection coordinates, and provides high-performance payload substitution.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from netspecter.fuzzer.intruder.models import (
    ParsedTemplateRequest,
    RequestPositionMarker,
)


class TemplateParser:
    """Parses raw HTTP requests or URL strings with injection markers."""

    @classmethod
    def parse(
        cls,
        raw_text: str,
        target_base_url: str = "",
        delimiter: str = "§",
    ) -> ParsedTemplateRequest:
        """
        Parses a raw request template or simple URL with position delimiters.
        Example raw_text:
            POST /api/auth HTTP/1.1
            Host: api.target.corp
            Content-Type: application/json

            {"user": "§admin§", "role": "§user§"}
        Or:
            https://target.corp/profile?id=§100§
        """
        raw_clean = raw_text.strip()
        delim = re.escape(delimiter)
        marker_pattern = re.compile(rf"{delim}(.*?){delim}")

        # Check if raw_text is a multi-line raw HTTP request or single URL
        lines = [line.strip("\r") for line in raw_clean.split("\n")]
        is_raw_http = len(lines) > 1 and any(
            lines[0].strip().endswith(("HTTP/1.0", "HTTP/1.1", "HTTP/2")) for _ in [1]
        )

        headers: dict[str, str] = {}
        body = ""
        method = "GET"
        url = ""

        if is_raw_http:
            # Parse Request-Line: METHOD PATH HTTP/X
            req_line = lines[0].strip()
            parts = req_line.split(" ")
            if len(parts) >= 2:
                method = parts[0].upper()
                path = parts[1]
            else:
                method = "GET"
                path = "/"

            # Separate headers and body (separated by empty line)
            header_lines: list[str] = []
            body_lines: list[str] = []
            in_body = False

            for line in lines[1:]:
                if not in_body and line.strip() == "":
                    in_body = True
                    continue
                if in_body:
                    body_lines.append(line)
                else:
                    header_lines.append(line)

            for h_line in header_lines:
                if ":" in h_line:
                    k, v = h_line.split(":", 1)
                    headers[k.strip()] = v.strip()

            body = "\n".join(body_lines)

            # Resolve host from headers or target_base_url
            host_header = headers.get("Host") or headers.get("host")
            if target_base_url:
                parsed_base = urlparse(target_base_url)
                scheme = parsed_base.scheme or "https"
                netloc = host_header or parsed_base.netloc
                url = f"{scheme}://{netloc}{path}"
            elif host_header:
                url = f"https://{host_header}{path}"
            else:
                url = f"http://localhost{path}"
        else:
            # Single-line URL or simplified input
            first_line = lines[0]
            if " " in first_line and any(
                first_line.startswith(m) for m in ["GET ", "POST ", "PUT ", "DELETE ", "PATCH "]
            ):
                method, url_part = first_line.split(" ", 1)
                url = url_part.strip()
            else:
                url = first_line.strip()
                method = "GET"

            if len(lines) > 1:
                body = "\n".join(lines[1:]).strip()
                if method == "GET":
                    method = "POST"

        # Find all markers across the raw template
        markers: list[RequestPositionMarker] = []
        baseline_payloads: list[str] = []

        pos_idx = 0
        for match in marker_pattern.finditer(raw_clean):
            original_val = match.group(1)
            baseline_payloads.append(original_val)
            markers.append(
                RequestPositionMarker(
                    position_index=pos_idx,
                    offset_start=match.start(),
                    offset_end=match.end(),
                    original_value=original_val,
                )
            )
            pos_idx += 1

        return ParsedTemplateRequest(
            method=method,
            url=url,
            headers=headers,
            body=body,
            raw_template=raw_clean,
            markers=markers,
            baseline_payloads=baseline_payloads,
        )

    @classmethod
    def substitute(
        cls,
        template: ParsedTemplateRequest,
        payloads: list[str],
        delimiter: str = "§",
    ) -> tuple[str, str, dict[str, str], str]:
        """
        Replaces position markers in the template with given payload values.
        Returns: (method, rendered_url, rendered_headers, rendered_body)
        """
        delim = re.escape(delimiter)
        pattern = re.compile(rf"{delim}(.*?){delim}")

        current_idx = 0

        def _repl(match: re.Match[str]) -> str:
            nonlocal current_idx
            if current_idx < len(payloads):
                val = payloads[current_idx]
            else:
                val = match.group(1)  # Fallback to original value
            current_idx += 1
            return str(val)

        # Substitute in URL
        rendered_url = pattern.sub(_repl, template.url)

        # Reset index for headers and body
        current_idx = 0

        # Substitute in headers
        rendered_headers: dict[str, str] = {}
        for k, v in template.headers.items():
            rendered_headers[k] = pattern.sub(_repl, v)

        # Substitute in body
        rendered_body = pattern.sub(_repl, template.body) if template.body else ""

        return template.method, rendered_url, rendered_headers, rendered_body
