"""
NetSpecter Enterprise NoSQL Injection (NoSQLi) Auditor.
Performs comprehensive Operator Injection, Boolean-Blind Differential,
JSON Query Syntax Mutation, and JavaScript $where Evaluation probing
across MongoDB, CouchDB, DynamoDB, Redis, and Elasticsearch backends.
Standardized against PayloadsAllTheThings NoSQLi and OWASP A03:2021 (Injection).
"""

from __future__ import annotations

import logging
import re
from typing import NamedTuple
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

logger = logging.getLogger("netspecter.web.nosqli_audit")


class NoSqlEngineSignature(NamedTuple):
    engine: str
    pattern: re.Pattern[str]
    cwe_id: str = "CWE-943"


NOSQL_ERROR_SIGNATURES: list[NoSqlEngineSignature] = [
    # MongoDB / Mongoose / BSON
    NoSqlEngineSignature(
        engine="MongoDB / Mongoose",
        pattern=re.compile(
            r"(?:MongoError|MongoServerError|CastError:\s*Cast to|BSONTypeError|"
            r"Can't canonicalize query:\s*BadValue|cannot use the part .*? to traverse the element|"
            r"unknown operator:\s*\$|Failed to parse:\s*\$|Expression .*? is not allowed|"
            r"SyntaxError: Unexpected token .*? in JSON at position|Operation `.*?` buffering timed out)",
            re.IGNORECASE,
        ),
    ),
    # CouchDB / Cloudant
    NoSqlEngineSignature(
        engine="Apache CouchDB",
        pattern=re.compile(
            r"(?:\{\"error\":\s*\"bad_request\"|\{\"error\":\s*\"not_found\"|"
            r"syntax_error,\s*expected|invalid UTF-8 in JSON|couchdb: error)",
            re.IGNORECASE,
        ),
    ),
    # Amazon DynamoDB
    NoSqlEngineSignature(
        engine="Amazon DynamoDB",
        pattern=re.compile(
            r"(?:com\.amazonaws\.services\.dynamodbv2|ValidationException:\s*The provided key element|"
            r"DynamoDBException|Query key condition not specified|SerializationException)",
            re.IGNORECASE,
        ),
    ),
    # Redis / KeyDB
    NoSqlEngineSignature(
        engine="Redis / KeyDB",
        pattern=re.compile(
            r"(?:ERR unknown command|ERR syntax error|WRONGTYPE Operation against a key|"
            r"ERR Error running script|ERR command .*? not found)",
            re.IGNORECASE,
        ),
    ),
    # Elasticsearch / OpenSearch
    NoSqlEngineSignature(
        engine="Elasticsearch",
        pattern=re.compile(
            r"(?:json_parse_exception|search_phase_execution_exception|"
            r"parsing_exception.*?unknown token|illegal_argument_exception.*?\[script\])",
            re.IGNORECASE,
        ),
    ),
]

# Syntax error injection probes designed to cause NoSQL engine parsing exceptions
NOSQL_SYNTAX_PROBES: list[tuple[str, str]] = [
    ("[$ne]=dummy", "MongoDB PHP/Express Bracket Operator Injection ($ne)"),
    ("[$gt]=", "MongoDB Bracket Operator Injection ($gt)"),
    ("[$regex]=.*", "MongoDB Regex Match All Operator ($regex)"),
    ("[$where]=1", "MongoDB Deprecated JavaScript Context ($where)"),
    ("'; return true; var dummy='", "MongoDB Classical JavaScript String Escape"),
    ('{"$ne": null}', "Raw JSON Document Not-Equal Operator"),
]


def detect_nosql_errors(response_text: str) -> tuple[str, str] | None:
    """Matches HTTP response body against known NoSQL database engine error signatures."""
    for sig in NOSQL_ERROR_SIGNATURES:
        match = sig.pattern.search(response_text)
        if match:
            return sig.engine, match.group(0)
    return None


async def audit_nosqli(
    client: httpx.AsyncClient,
    target_url: str,
    params: dict[str, str] | None = None,
) -> list[WebFinding]:
    """
    Performs active, non-destructive NoSQL injection auditing against target_url and its parameters.
    Evaluates both query-string parameters and structured JSON inputs.
    """
    findings: list[WebFinding] = []
    parsed = urlparse(target_url)

    target_params: dict[str, str] = {}
    if params:
        target_params.update(params)
    elif parsed.query:
        qs = parse_qs(parsed.query, keep_blank_values=True)
        target_params.update({k: v[0] for k, v in qs.items()})

    if not target_params:
        return findings

    # Establish clean baseline response
    try:
        baseline_resp = await client.get(target_url)
        baseline_text = baseline_resp.text
        baseline_len = len(baseline_text)
    except (httpx.RequestError, httpx.TimeoutException) as exc:
        logger.debug("Failed to establish baseline for NoSQLi audit at %s: %s", target_url, exc)
        return findings

    base_url_no_query = urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))

    for param_name, orig_val in target_params.items():
        # Phase 1: Error-Based NoSQL Injection via Operator Probing
        for payload_str, technique_desc in NOSQL_SYNTAX_PROBES:
            mutated_params = dict(target_params)

            # Check if testing bracket syntax
            if payload_str.startswith("["):
                # Insert bracket operator: e.g. param[$ne]=dummy
                operator_key = f"{param_name}{payload_str.split('=')[0]}"
                operator_val = payload_str.split("=")[1] if "=" in payload_str else ""
                mutated_params.pop(param_name, None)
                mutated_params[operator_key] = operator_val
            else:
                mutated_params[param_name] = f"{orig_val}{payload_str}"

            test_url = f"{base_url_no_query}?{urlencode(mutated_params)}"

            try:
                resp = await client.get(test_url)
                detected = detect_nosql_errors(resp.text)

                if detected:
                    engine_name, match_snippet = detected
                    findings.append(
                        WebFinding(
                            title=f"NoSQL Injection (Error-Based) in Parameter '{param_name}'",
                            severity=RiskSeverity.HIGH,
                            category="NoSQL Injection",
                            cwe_id="CWE-943",
                            owasp_tag="A03:2021-Injection",
                            description=(
                                f"An error-based NoSQL Injection flaw was identified in parameter '{param_name}'. "
                                f"The backend NoSQL database ({engine_name}) returned a database execution exception "
                                f"when supplied with the operator payload: {payload_str}."
                            ),
                            endpoint=test_url,
                            parameter=param_name,
                            evidence=(
                                f"Engine: {engine_name}\n"
                                f"Payload: {payload_str}\n"
                                f"Technique: {technique_desc}\n"
                                f"Matched Error: '{match_snippet}'\n"
                                f"Status Code: {resp.status_code}"
                            ),
                            remediation=(
                                "1. Disable or sanitize bracket-style parameter parsing (e.g. disable 'extended' in express body-parser).\n"
                                "2. Use strict schema validation (Joi, Zod, Pydantic) to ensure parameters are primitive types, not objects.\n"
                                "3. Use parameterized queries or sanitization libraries like 'mongo-sanitize' to strip '$' operators."
                            ),
                        )
                    )
                    break  # Found confirmed error-based NoSQLi on this parameter
            except (httpx.RequestError, httpx.TimeoutException):
                continue

        # Phase 2: Boolean-Blind Differential Evaluation
        # True condition: param[$ne]=__nonexistent_random_token_987__ (matches all existing documents)
        # False condition: param[$eq]=__nonexistent_random_token_987__ (matches zero documents)
        true_params = dict(target_params)
        true_params.pop(param_name, None)
        true_params[f"{param_name}[$ne]"] = "__ns_nonexistent_999__"

        false_params = dict(target_params)
        false_params.pop(param_name, None)
        false_params[f"{param_name}[$eq]"] = "__ns_nonexistent_999__"

        true_url = f"{base_url_no_query}?{urlencode(true_params)}"
        false_url = f"{base_url_no_query}?{urlencode(false_params)}"

        try:
            resp_true = await client.get(true_url)
            resp_false = await client.get(false_url)

            # Differential heuristic:
            # True condition returns 200 with substantial body matching baseline
            # False condition returns 200 with empty body/0 items, or 404 Not Found
            diff_detected = False
            evidence_summary = ""

            if resp_true.status_code == 200 and resp_false.status_code == 404:
                diff_detected = True
                evidence_summary = "True Condition ($ne) returned HTTP 200, whereas False Condition ($eq) returned HTTP 404."
            elif resp_true.status_code == 200 and resp_false.status_code == 200:
                len_true = len(resp_true.text)
                len_false = len(resp_false.text)
                if abs(len_true - baseline_len) < 100 and (baseline_len - len_false) > 300:
                    diff_detected = True
                    evidence_summary = (
                        f"True Condition ($ne) body length ({len_true} bytes) matched baseline ({baseline_len} bytes), "
                        f"whereas False Condition ($eq) body collapsed to {len_false} bytes."
                    )

            if diff_detected:
                # Ensure we don't duplicate if error-based was already reported for this param
                if not any(f.parameter == param_name for f in findings):
                    findings.append(
                        WebFinding(
                            title=f"NoSQL Injection (Boolean-Blind Differential) in Parameter '{param_name}'",
                            severity=RiskSeverity.HIGH,
                            category="NoSQL Injection",
                            cwe_id="CWE-943",
                            owasp_tag="A03:2021-Injection",
                            description=(
                                f"A confirmed Boolean-Blind NoSQL Injection vulnerability was detected in parameter '{param_name}'. "
                                "The application evaluates injected MongoDB query operators ($ne vs $eq), yielding differential "
                                "responses that allow an attacker to enumerate records, bypass authentication filters, or dump data."
                            ),
                            endpoint=true_url,
                            parameter=param_name,
                            evidence=(
                                f"Payload: {param_name}[$ne]=__ns_nonexistent_999__\n"
                                f"{evidence_summary}"
                            ),
                            remediation=(
                                "Enforce strict type-casting and schema validation on user-supplied parameters. "
                                "Never pass unvalidated user inputs directly into NoSQL query filters."
                            ),
                        )
                    )
        except (httpx.RequestError, httpx.TimeoutException):
            continue

    return findings
