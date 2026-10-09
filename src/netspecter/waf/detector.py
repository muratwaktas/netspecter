"""
NetSpecter WAF & CDN Core Detection Algorithm.
Combines passive header/cookie analysis with active benign provocation probes
to accurately fingerprint Web Application Firewalls and calculate confidence scores.
"""

from __future__ import annotations

import re

import httpx

from netspecter.core.models import WafMatch
from netspecter.waf.signatures import WAF_SIGNATURES, WafSignature


def analyze_response_for_waf(
    response: httpx.Response,
    sig: WafSignature,
    is_probe: bool = False,
) -> tuple[float, list[str], list[str], list[str]]:
    """
    Evaluates an HTTP response against a WafSignature.
    Returns (score, matched_headers, matched_cookies, matched_body).
    """
    score = 0.0
    matched_headers: list[str] = []
    matched_cookies: list[str] = []
    matched_body: list[str] = []

    resp_headers = {k.lower(): v for k, v in response.headers.items()}
    body_text = response.text[:25000]  # First 25KB

    # 1. Match Headers
    for h_name, h_pattern in sig.headers.items():
        h_name_lower = h_name.lower()
        if h_name_lower in resp_headers:
            val = resp_headers[h_name_lower]
            if h_pattern is None:
                matched_headers.append(f"{h_name}: {val}")
                score += 35.0
            else:
                if re.search(h_pattern, val, re.IGNORECASE):
                    matched_headers.append(f"{h_name}: {val}")
                    score += 45.0

    # 2. Match Cookies
    raw_cookies = response.headers.get_list("set-cookie")
    for cookie_header in raw_cookies:
        for c_prefix in sig.cookies:
            if c_prefix.lower() in cookie_header.lower():
                matched_cookies.append(c_prefix)
                score += 30.0

    # 3. Match Body Signatures (especially if probe triggered a block or challenge)
    for b_pat in sig.block_body_patterns:
        if b_pat.lower() in body_text.lower():
            matched_body.append(b_pat)
            score += 55.0

    # 4. Status code alignment if this was a provocation probe
    if is_probe and response.status_code in sig.block_status_codes:
        if matched_headers or matched_cookies or matched_body:
            score += 25.0

    # Deduplicate
    matched_headers = list(set(matched_headers))
    matched_cookies = list(set(matched_cookies))
    matched_body = list(set(matched_body))

    return min(100.0, score), matched_headers, matched_cookies, matched_body


def evaluate_all_wafs(
    baseline_response: httpx.Response,
    probe_response: httpx.Response | None = None,
) -> list[WafMatch]:
    """
    Evaluates both baseline response and optional provocation probe against all known WAF signatures.
    Returns sorted list of matches with confidence >= 40.0%.
    """
    matches: list[WafMatch] = []

    for sig in WAF_SIGNATURES:
        # Evaluate baseline
        b_score, b_headers, b_cookies, b_body = analyze_response_for_waf(
            baseline_response, sig, is_probe=False
        )

        # Evaluate probe if available
        p_score: float = 0.0
        p_headers: list[str] = []
        p_cookies: list[str] = []
        p_body: list[str] = []
        block_code = None
        if probe_response:
            block_code = probe_response.status_code
            p_score, p_headers, p_cookies, p_body = analyze_response_for_waf(
                probe_response, sig, is_probe=True
            )

        total_confidence = max(b_score, p_score)
        # If both baseline and probe provided matching telemetry, boost confidence
        if b_score > 0 and p_score > 0:
            total_confidence = min(100.0, total_confidence + 15.0)

        all_headers = list(set(b_headers + p_headers))
        all_cookies = list(set(b_cookies + p_cookies))
        all_body = list(set(b_body + p_body))

        if total_confidence >= 40.0:
            matches.append(
                WafMatch(
                    provider=sig.provider,
                    confidence=round(total_confidence, 1),
                    category=sig.category,
                    matched_headers=all_headers,
                    matched_cookies=all_cookies,
                    matched_body=all_body,
                    block_status_code=block_code if (p_score > 0) else None,
                )
            )

    matches.sort(key=lambda m: m.confidence, reverse=True)
    return matches
