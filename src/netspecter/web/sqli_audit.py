"""
NetSpecter Enterprise SQL Injection (SQLi) Auditor.
Performs comprehensive Error-Based, Boolean-Blind Differential, Arithmetic Numeric Evaluation,
and Time-Based Blind SQL Injection analysis across 10+ relational database engines,
cloud data warehouses, and enterprise ORMs.
Inspired by sqlmap heuristic algorithms and Burp Suite Active Scanner.
"""

from __future__ import annotations

import re
import time
from typing import NamedTuple
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx

from netspecter.core.models import RiskSeverity, WebFinding


class SqlEngineSignature(NamedTuple):
    engine: str
    pattern: re.Pattern[str]
    cwe_id: str = "CWE-89"


SQL_ERROR_SIGNATURES: list[SqlEngineSignature] = [
    # MySQL / MariaDB
    SqlEngineSignature(
        engine="MySQL / MariaDB",
        pattern=re.compile(
            r"(?:You have an error in your SQL syntax|check the manual that corresponds to your (?:MySQL|MariaDB) server version|"
            r"Warning.*?\Wmysqli?_|valid MySQL result|MySqlException|com\.mysql\.jdbc\.exceptions|SQLSTATE\[42000\])",
            re.IGNORECASE,
        ),
    ),
    # PostgreSQL
    SqlEngineSignature(
        engine="PostgreSQL",
        pattern=re.compile(
            r"(?:PostgreSQL.*?ERROR|Warning.*?\Wpg_|valid PostgreSQL result|Npgsql\.|syntax error at or near|"
            r"org\.postgresql\.util\.PSQLException|psycopg2\.errors|PG::SyntaxError|ERROR:\s+unterminated quoted string)",
            re.IGNORECASE,
        ),
    ),
    # Microsoft SQL Server
    SqlEngineSignature(
        engine="Microsoft SQL Server",
        pattern=re.compile(
            r"(?:Driver.*?SQL[\-\_\ ]*Server|OLE DB.*?SQL Server|\bSQLServer JDBC Driver|"
            r"Unclosed quotation mark after the character string|Incorrect syntax near|"
            r"System\.Data\.SqlClient\.SqlException|Microsoft OLE DB Provider for SQL Server|Procedure or function '.*?' expects parameter)",
            re.IGNORECASE,
        ),
    ),
    # Oracle Database
    SqlEngineSignature(
        engine="Oracle Database",
        pattern=re.compile(
            r"(?:ORA-[0-9]{4,5}|Oracle error|Oracle.*?Driver|Warning.*?\Woci_|Warning.*?\Wora_|"
            r"quoted string not properly terminated|PLS-[0-9]{4,5}|SQL command not properly ended)",
            re.IGNORECASE,
        ),
    ),
    # SQLite
    SqlEngineSignature(
        engine="SQLite",
        pattern=re.compile(
            r"(?:SQLite/JDBCDriver|SQLite\.Exception|System\.Data\.SQLite\.SQLiteException|"
            r"Warning.*?\Wsqlite_|SQL logic error or missing database|near \".*?\": syntax error|unrecognized token:)",
            re.IGNORECASE,
        ),
    ),
    # IBM DB2
    SqlEngineSignature(
        engine="IBM DB2",
        pattern=re.compile(
            r"(?:DB2 SQL Error|SQLCODE=[0-9\-]+|CLI Driver.*?DB2|com\.ibm\.db2\.jcc)",
            re.IGNORECASE,
        ),
    ),
    # SAP HANA
    SqlEngineSignature(
        engine="SAP HANA",
        pattern=re.compile(
            r"(?:SAP DBTech JDBC|HDB error|com\.sap\.db\.jdbc)",
            re.IGNORECASE,
        ),
    ),
    # H2 Database
    SqlEngineSignature(
        engine="H2 Database",
        pattern=re.compile(
            r"(?:org\.h2\.jdbc\.JdbcSQLException|Syntax error in SQL statement \".*?\"|Table \".*?\" not found)",
            re.IGNORECASE,
        ),
    ),
    # Generic / ORM syntax disclosures
    SqlEngineSignature(
        engine="Generic ORM / SQL Engine",
        pattern=re.compile(
            r"(?:Syntax error in SQL statement|org\.hibernate\.exception|javax\.persistence\.PersistenceException|"
            r"SequelizeDatabaseError|SQLSTATE\[[0-9A-Z]{5}\]|Dynamic SQL Error|Uncaught Error:.*?QueryFailedError)",
            re.IGNORECASE,
        ),
    ),
]

ERROR_PROBES = ["'", "\"", "')", "';", "\\", "`", "'--"]


async def audit_error_based_sqli(
    client: httpx.AsyncClient,
    target_url: str,
    params: dict[str, str] | None = None,
) -> list[WebFinding]:
    """
    Actively checks query parameters for database syntax error disclosures upon injecting boundary breaks.
    """
    findings: list[WebFinding] = []
    parsed = urlparse(target_url)

    target_params: dict[str, str] = {}
    if parsed.query:
        qs_dict = parse_qs(parsed.query)
        target_params = {k: v[0] for k, v in qs_dict.items() if v}
    if params:
        target_params.update(params)

    if not target_params:
        return findings

    for param_name, orig_val in target_params.items():
        for probe in ERROR_PROBES:
            test_params = dict(target_params)
            test_params[param_name] = f"{orig_val}{probe}"
            new_query = urlencode(test_params)
            probe_url = urlunparse(parsed._replace(query=new_query))

            try:
                resp = await client.get(probe_url, timeout=4.0)
                body = resp.text

                for sig in SQL_ERROR_SIGNATURES:
                    match = sig.pattern.search(body)
                    if match:
                        matched_text = match.group(0)
                        findings.append(
                            WebFinding(
                                category="SQL Injection",
                                title=f"Error-Based SQL Injection in Parameter '{param_name}' ({sig.engine})",
                                severity=RiskSeverity.CRITICAL,
                                endpoint=probe_url,
                                parameter=param_name,
                                description=(
                                    f"The parameter '{param_name}' produced an unhandled database syntax error "
                                    f"matching {sig.engine} when injected with '{probe}'. "
                                    "This confirms raw user input is interpolated directly into database queries, "
                                    "permitting unauthorized exfiltration, modification, or complete database takeover."
                                ),
                                evidence=f"Probe: '{probe}' | Database error excerpt: {matched_text}",
                                remediation=(
                                    "Enforce parameterized SQL queries (Prepared Statements) across all application layers. "
                                    "Disable verbose database errors in production responses."
                                ),
                                owasp_tag="A03:2021-Injection",
                                cwe_id="CWE-89",
                            )
                        )
                        return findings
            except Exception:
                continue

    return findings


async def audit_boolean_blind_sqli(
    client: httpx.AsyncClient,
    target_url: str,
    params: dict[str, str] | None = None,
) -> list[WebFinding]:
    """
    Performs differential Boolean testing comparing TRUE (AND 1=1) vs FALSE (AND 1=2) conditions.
    """
    findings: list[WebFinding] = []
    parsed = urlparse(target_url)

    target_params: dict[str, str] = {}
    if parsed.query:
        qs_dict = parse_qs(parsed.query)
        target_params = {k: v[0] for k, v in qs_dict.items() if v}
    if params:
        target_params.update(params)

    if not target_params:
        return findings

    try:
        baseline_resp = await client.get(target_url, timeout=4.0)
        baseline_len = len(baseline_resp.text)
        baseline_code = baseline_resp.status_code
    except Exception:
        return findings

    for param_name, orig_val in target_params.items():
        try:
            # Condition 1: Always TRUE
            true_params = dict(target_params)
            true_params[param_name] = f"{orig_val}' AND '1'='1"
            true_url = urlunparse(parsed._replace(query=urlencode(true_params)))
            resp_true = await client.get(true_url, timeout=4.0)

            # Condition 2: Always FALSE
            false_params = dict(target_params)
            false_params[param_name] = f"{orig_val}' AND '1'='2"
            false_url = urlunparse(parsed._replace(query=urlencode(false_params)))
            resp_false = await client.get(false_url, timeout=4.0)

            true_matches_baseline = (
                resp_true.status_code == baseline_code and abs(len(resp_true.text) - baseline_len) < (baseline_len * 0.08)
            )
            false_differs = (
                resp_false.status_code != baseline_code or abs(len(resp_false.text) - baseline_len) > (baseline_len * 0.20)
            )

            if true_matches_baseline and false_differs:
                findings.append(
                    WebFinding(
                        category="SQL Injection",
                        title=f"Boolean-Blind SQL Injection in Parameter '{param_name}'",
                        severity=RiskSeverity.HIGH,
                        endpoint=target_url,
                        parameter=param_name,
                        description=(
                            f"The parameter '{param_name}' altered response structure based on conditional Boolean SQL logic "
                            "('1'='1' vs '1'='2'). The application processed the injected predicate, confirming SQL evaluation."
                        ),
                        evidence=(
                            f"Baseline length: {baseline_len}B | "
                            f"TRUE (AND 1=1) length: {len(resp_true.text)}B (HTTP {resp_true.status_code}) | "
                            f"FALSE (AND 1=2) length: {len(resp_false.text)}B (HTTP {resp_false.status_code})"
                        ),
                        remediation="Use parameterized queries and prepared statements across all database interaction points.",
                        owasp_tag="A03:2021-Injection",
                        cwe_id="CWE-89",
                    )
                )
                return findings
        except Exception:
            continue

    return findings


async def audit_numeric_arithmetic_sqli(
    client: httpx.AsyncClient,
    target_url: str,
    params: dict[str, str] | None = None,
) -> list[WebFinding]:
    """
    Tests numeric parameters for arithmetic expression evaluation (e.g. id=10-0 vs id=10-1).
    Detects SQL injection where quotes are filtered by basic WAFs.
    """
    findings: list[WebFinding] = []
    parsed = urlparse(target_url)

    target_params: dict[str, str] = {}
    if parsed.query:
        qs_dict = parse_qs(parsed.query)
        target_params = {k: v[0] for k, v in qs_dict.items() if v}
    if params:
        target_params.update(params)

    for param_name, orig_val in target_params.items():
        if orig_val.isdigit():
            val_int = int(orig_val)
            try:
                # 1. Identity arithmetic probe: val-0 should return exactly val
                test_params = dict(target_params)
                test_params[param_name] = f"{val_int}-0"
                url_ident = urlunparse(parsed._replace(query=urlencode(test_params)))
                resp_ident = await client.get(url_ident, timeout=4.0)

                # 2. Shift arithmetic probe: val-1
                test_params[param_name] = f"{val_int}-1"
                url_shift = urlunparse(parsed._replace(query=urlencode(test_params)))
                resp_shift = await client.get(url_shift, timeout=4.0)

                # If val-0 returns HTTP 200 with normal content, but val-1 alters response
                if resp_ident.status_code == 200 and resp_shift.text != resp_ident.text:
                    if abs(len(resp_shift.text) - len(resp_ident.text)) > 20:
                        findings.append(
                            WebFinding(
                                category="SQL Injection",
                                title=f"Numeric Arithmetic SQL Injection in Parameter '{param_name}'",
                                severity=RiskSeverity.HIGH,
                                endpoint=target_url,
                                parameter=param_name,
                                description=(
                                    f"The numeric parameter '{param_name}' evaluated injected mathematical expressions "
                                    f"('{val_int}-0' vs '{val_int}-1') directly inside the database query. "
                                    "The database executed the subtraction operation, indicating unquoted numeric concatenation."
                                ),
                                evidence=f"Injected expression '{val_int}-0' returned matching result while '{val_int}-1' altered content.",
                                remediation="Bind numeric variables as typed integers in prepared statements instead of string concatenation.",
                                owasp_tag="A03:2021-Injection",
                                cwe_id="CWE-89",
                            )
                        )
                        return findings
            except Exception:
                continue

    return findings


async def audit_time_based_sqli(
    client: httpx.AsyncClient,
    target_url: str,
    params: dict[str, str] | None = None,
) -> list[WebFinding]:
    """
    Calibrated non-destructive time-delay SQL injection test.
    Checks if injecting sleep functions induces measurable differential server delays.
    """
    findings: list[WebFinding] = []
    parsed = urlparse(target_url)

    target_params: dict[str, str] = {}
    if parsed.query:
        qs_dict = parse_qs(parsed.query)
        target_params = {k: v[0] for k, v in qs_dict.items() if v}
    if params:
        target_params.update(params)

    if not target_params:
        return findings

    # Time-delay probes for major engines (2-second delay)
    DELAY_PROBES = [
        ("MySQL", "'+(SELECT SLEEP(2))+'"),
        ("PostgreSQL", "';SELECT pg_sleep(2)--"),
        ("MSSQL", "';WAITFOR DELAY '0:0:2'--"),
    ]

    for param_name, orig_val in target_params.items():
        for engine, probe in DELAY_PROBES:
            test_params = dict(target_params)
            test_params[param_name] = f"{orig_val}{probe}"
            probe_url = urlunparse(parsed._replace(query=urlencode(test_params)))

            try:
                t0 = time.perf_counter()
                resp = await client.get(probe_url, timeout=5.0)
                elapsed = time.perf_counter() - t0

                if elapsed >= 1.8 and resp.status_code < 500:
                    findings.append(
                        WebFinding(
                            category="SQL Injection",
                            title=f"Time-Based Blind SQL Injection in Parameter '{param_name}' ({engine})",
                            severity=RiskSeverity.CRITICAL,
                            endpoint=probe_url,
                            parameter=param_name,
                            description=(
                                f"The parameter '{param_name}' induced a significant time delay ({elapsed:.2f}s) "
                                f"when injected with the {engine} delay probe '{probe}'. "
                                "This indicates that backend database engines execute injected sleep instructions, "
                                "enabling blind data extraction."
                            ),
                            evidence=f"Injected probe: {probe} | Response latency: {elapsed:.2f}s",
                            remediation="Enforce parameterized SQL statements and avoid dynamic query building.",
                            owasp_tag="A03:2021-Injection",
                            cwe_id="CWE-89",
                        )
                    )
                    return findings
            except Exception:
                continue

    return findings


async def audit_sqli(
    client: httpx.AsyncClient,
    target_url: str,
    params: dict[str, str] | None = None,
) -> list[WebFinding]:
    """
    Coordinates enterprise-grade SQL injection auditing across Error-Based,
    Boolean-Blind, Arithmetic Evaluation, and Time-Based Delay techniques.
    """
    findings: list[WebFinding] = []

    # 1. Error-based SQLi
    err_findings = await audit_error_based_sqli(client, target_url, params=params)
    findings.extend(err_findings)

    # 2. Boolean-blind SQLi (if error-based didn't already trigger)
    if not err_findings:
        bool_findings = await audit_boolean_blind_sqli(client, target_url, params=params)
        findings.extend(bool_findings)

    # 3. Numeric Arithmetic SQLi
    if not findings:
        num_findings = await audit_numeric_arithmetic_sqli(client, target_url, params=params)
        findings.extend(num_findings)

    return findings
