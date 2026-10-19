"""
NetSpecter Enterprise Broken Object Level Authorization (BOLA / IDOR) Auditor.
Performs active differential security analysis against numeric identifiers, UUIDs,
path parameters, HTTP parameter pollution (HPP), and unauthenticated access vectors.
Standardized against OWASP API Security Top 10 (API1:2023) and CWE-639.
"""

from __future__ import annotations

import json
import logging
import re
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

logger = logging.getLogger("netspecter.web.idor_audit")

# High-risk parameter names commonly associated with object identification
IDOR_PARAM_NAMES = frozenset(
    {
        "id",
        "user_id",
        "userid",
        "account_id",
        "accountid",
        "doc_id",
        "docid",
        "order_id",
        "orderid",
        "file_id",
        "fileid",
        "org_id",
        "profile_id",
        "customer_id",
        "invoice_id",
        "report_id",
        "item_id",
        "msg_id",
        "message_id",
        "txn_id",
        "transaction_id",
    }
)

UUID_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)

NUMERIC_PATH_PATTERN = re.compile(r"/(?P<id>[0-9]{1,10})(?=/|$|\?|\.)")
UUID_PATH_PATTERN = re.compile(
    r"/(?P<uuid>[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?=/|$|\?|\.)",
    re.IGNORECASE,
)

SOFT_404_INDICATORS = [
    re.compile(
        r"(?:not found|does not exist|item not found|no such record|record not found|invalid id)",
        re.IGNORECASE,
    ),
    re.compile(r"(?:error 404|page not found|access denied|unauthorized)", re.IGNORECASE),
]


def is_soft_404(response_text: str) -> bool:
    """Detects soft-404 error responses that return HTTP 200 despite missing objects."""
    if not response_text.strip():
        return True
    return any(p.search(response_text) for p in SOFT_404_INDICATORS)


def _looks_like_valid_data(response: httpx.Response) -> bool:
    """Evaluates whether the response content represents valid application data."""
    if response.status_code != 200:
        return False
    text = response.text.strip()
    if not text or is_soft_404(text):
        return False

    # Prefer JSON objects with keys
    if text.startswith(("{", "[")):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict) and len(parsed) > 0:
                return True
            if isinstance(parsed, list) and len(parsed) > 0:
                return True
        except Exception:
            pass

    # Non-trivial HTML/XML text
    return len(text) > 40


async def audit_idor(
    client: httpx.AsyncClient,
    target_url: str,
    params: dict[str, str] | None = None,
) -> list[WebFinding]:
    """
    Performs active, non-destructive Broken Object Level Authorization (BOLA / IDOR) auditing
    against URL parameters, path segments, and authorization headers.
    """
    findings: list[WebFinding] = []
    parsed = urlparse(target_url)

    target_params: dict[str, str] = {}
    if params:
        target_params.update(params)
    elif parsed.query:
        qs = parse_qs(parsed.query, keep_blank_values=True)
        target_params.update({k: v[0] for k, v in qs.items()})

    # 1. Establish baseline response
    try:
        baseline_resp = await client.get(target_url)
        baseline_status = baseline_resp.status_code
        baseline_text = baseline_resp.text
        baseline_len = len(baseline_text)
    except (httpx.RequestError, httpx.TimeoutException) as exc:
        logger.debug("Failed to establish baseline for IDOR audit at %s: %s", target_url, exc)
        return findings

    base_url_no_query = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))

    # --- Phase 1: Query Parameter IDOR Probing ---
    for param_name, orig_val in target_params.items():
        is_candidate = (
            param_name.lower() in IDOR_PARAM_NAMES
            or "id" in param_name.lower()
            or orig_val.isdigit()
            or bool(UUID_PATTERN.match(orig_val))
        )
        if not is_candidate:
            continue

        # Strategy A: Numeric Sequence Stepping (Horizontal BOLA)
        if orig_val.isdigit():
            val_int = int(orig_val)
            stepped_values = [str(val_int + 1), str(max(0, val_int - 1)), "1", "0"]

            for step_val in stepped_values:
                if step_val == orig_val:
                    continue

                mutated_params = dict(target_params)
                mutated_params[param_name] = step_val
                test_url = f"{base_url_no_query}?{urlencode(mutated_params)}"

                try:
                    resp = await client.get(test_url)
                    if _looks_like_valid_data(resp) and resp.text != baseline_text:
                        findings.append(
                            WebFinding(
                                title=f"Broken Object Level Authorization (BOLA / IDOR) in Parameter '{param_name}'",
                                severity=RiskSeverity.HIGH,
                                category="Broken Object Level Authorization",
                                cwe_id="CWE-639",
                                owasp_tag="API1:2023-Broken Object Level Authorization",
                                description=(
                                    f"The application permits accessing different object records by cycling the numeric '{param_name}' "
                                    f"parameter from '{orig_val}' to '{step_val}'. The server returned an unauthorized valid data response (HTTP 200) "
                                    "instead of validating that the requester owns or is authorized to read the target object."
                                ),
                                endpoint=test_url,
                                parameter=param_name,
                                evidence=(
                                    f"Original Parameter: {param_name}={orig_val} (Baseline Length: {baseline_len})\n"
                                    f"Mutated Parameter: {param_name}={step_val} (Response Length: {len(resp.text)})\n"
                                    f"Status: HTTP {resp.status_code} (Valid Resource Returned Without Access Control)"
                                ),
                                remediation=(
                                    "1. Enforce server-side record ownership checks on every request, verifying the authenticated session owns the object.\n"
                                    "2. Use unpredictable, cryptographically random identifiers (UUIDv4) instead of sequential numeric IDs.\n"
                                    "3. Enforce Fine-Grained Authorization (FGA) policies using Policy-as-Code (e.g. OPA, Cedar)."
                                ),
                            )
                        )
                        break  # Found confirmed IDOR on this parameter
                except (httpx.RequestError, httpx.TimeoutException):
                    continue

        # Strategy B: UUID Zero Mutation
        elif UUID_PATTERN.match(orig_val):
            nil_uuid = "00000000-0000-0000-0000-000000000000"
            mutated_params = dict(target_params)
            mutated_params[param_name] = nil_uuid
            test_url = f"{base_url_no_query}?{urlencode(mutated_params)}"

            try:
                resp = await client.get(test_url)
                if _looks_like_valid_data(resp) and resp.text != baseline_text:
                    findings.append(
                        WebFinding(
                            title=f"Broken Object Level Authorization (UUID Nil BOLA) in Parameter '{param_name}'",
                            severity=RiskSeverity.HIGH,
                            category="Broken Object Level Authorization",
                            cwe_id="CWE-639",
                            owasp_tag="API1:2023-Broken Object Level Authorization",
                            description=(
                                f"The application returns a valid object when the UUID parameter '{param_name}' is set to the nil UUID "
                                f"('{nil_uuid}'). This indicates default tenant or administrative record exposure."
                            ),
                            endpoint=test_url,
                            parameter=param_name,
                            evidence=f"Nil UUID probe returned HTTP {resp.status_code} with {len(resp.text)} bytes.",
                            remediation="Validate that the requested UUID exists, is non-nil, and belongs explicitly to the authenticated tenant.",
                        )
                    )
            except (httpx.RequestError, httpx.TimeoutException):
                pass

        # Strategy C: HTTP Parameter Pollution (HPP) Array Bypass
        hpp_url = (
            f"{target_url}&{param_name}=0" if "?" in target_url else f"{target_url}?{param_name}=0"
        )
        try:
            resp_hpp = await client.get(hpp_url)
            if (
                _looks_like_valid_data(resp_hpp)
                and resp_hpp.status_code == 200
                and resp_hpp.text != baseline_text
            ):
                if not any(f.parameter == param_name for f in findings):
                    findings.append(
                        WebFinding(
                            title=f"HTTP Parameter Pollution (HPP) Object Authorization Bypass in Parameter '{param_name}'",
                            severity=RiskSeverity.MEDIUM,
                            category="Broken Object Level Authorization",
                            cwe_id="CWE-235",
                            owasp_tag="API1:2023-Broken Object Level Authorization",
                            description=(
                                f"Supplying duplicate '{param_name}' parameters caused the backend to process an alternate object "
                                "identifier while bypassing front-end validation middleware."
                            ),
                            endpoint=hpp_url,
                            parameter=param_name,
                            evidence=f"Duplicated {param_name} returned HTTP 200 with alternate data payload.",
                            remediation="Reject requests containing duplicated HTTP query parameters or enforce strict parameter canonicalization.",
                        )
                    )
        except (httpx.RequestError, httpx.TimeoutException):
            pass

    # --- Phase 2: Path-Based IDOR Probing (/api/users/100 -> /api/users/101) ---
    path_num_match = NUMERIC_PATH_PATTERN.search(parsed.path)
    if path_num_match and not any(
        f.category == "Broken Object Level Authorization" for f in findings
    ):
        orig_id_str = path_num_match.group("id")
        orig_num = int(orig_id_str)
        alt_ids = [str(orig_num + 1), str(max(0, orig_num - 1)), "1", "0"]

        for alt_id in alt_ids:
            if alt_id == orig_id_str:
                continue

            mutated_path = (
                parsed.path[: path_num_match.start("id")]
                + alt_id
                + parsed.path[path_num_match.end("id") :]
            )
            mutated_url = urlunparse(
                (
                    parsed.scheme,
                    parsed.netloc,
                    mutated_path,
                    parsed.params,
                    parsed.query,
                    parsed.fragment,
                )
            )

            try:
                resp_path = await client.get(mutated_url)
                if _looks_like_valid_data(resp_path) and resp_path.text != baseline_text:
                    findings.append(
                        WebFinding(
                            title="Broken Object Level Authorization (Path-Based IDOR)",
                            severity=RiskSeverity.HIGH,
                            category="Broken Object Level Authorization",
                            cwe_id="CWE-639",
                            owasp_tag="API1:2023-Broken Object Level Authorization",
                            description=(
                                f"The REST endpoint '{parsed.path}' exposes records of other tenants by modifying the "
                                f"path identifier from '{orig_id_str}' to '{alt_id}'. The server returned HTTP 200 without access controls."
                            ),
                            endpoint=mutated_url,
                            parameter=f"path:{orig_id_str}",
                            evidence=(
                                f"Original Path: {parsed.path} (Status {baseline_status})\n"
                                f"Mutated Path: {mutated_path} (Status {resp_path.status_code}, Length {len(resp_path.text)})\n"
                                "Response verified as distinct valid data."
                            ),
                            remediation="Ensure the backend framework authorizes path resource parameters against the authenticated identity.",
                        )
                    )
                    break
            except (httpx.RequestError, httpx.TimeoutException):
                continue

    return findings
