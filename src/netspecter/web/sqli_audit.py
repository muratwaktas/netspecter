"""
NetSpecter Enterprise SQL Injection (SQLi) Auditor.
Performs non-destructive Error-Based and Differential Boolean-Blind SQL Injection detection
across MySQL, PostgreSQL, Microsoft SQL Server, Oracle, SQLite, and enterprise ORMs.
"""

from __future__ import annotations

import re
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
            r"Warning.*?\Wmysqli?_|valid MySQL result|MySqlException|com\.mysql\.jdbc\.exceptions)",
            re.IGNORECASE,
        ),
    ),
    # PostgreSQL
    SqlEngineSignature(
        engine="PostgreSQL",
        pattern=re.compile(
            r"(?:PostgreSQL.*?ERROR|Warning.*?\Wpg_|valid PostgreSQL result|Npgsql\.|syntax error at or near|"
            r"org\.postgresql\.util\.PSQLException|psycopg2\.errors|PG::SyntaxError)",
            re.IGNORECASE,
        ),
    ),
    # Microsoft SQL Server
    SqlEngineSignature(
        engine="Microsoft SQL Server",
        pattern=re.compile(
            r"(?:Driver.*?SQL[\-\_\ ]*Server|OLE DB.*?SQL Server|\bSQLServer JDBC Driver|"
            r"Unclosed quotation mark after the character string|Incorrect syntax near|"
            r"System\.Data\.SqlClient\.SqlException|Microsoft OLE DB Provider for SQL Server)",
            re.IGNORECASE,
        ),
    ),
    # Oracle
    SqlEngineSignature(
        engine="Oracle Database",
        pattern=re.compile(
            r"(?:ORA-[0-9]{4,5}|Oracle error|Oracle.*?Driver|Warning.*?\Woci_|Warning.*?\Wora_|"
            r"quoted string not properly terminated|PLS-[0-9]{4,5})",
            re.IGNORECASE,
        ),
    ),
    # SQLite
    SqlEngineSignature(
        engine="SQLite",
        pattern=re.compile(
            r"(?:SQLite/JDBCDriver|SQLite\.Exception|System\.Data\.SQLite\.SQLiteException|"
            r"Warning.*?\Wsqlite_|SQL logic error or missing database|near \".*?\": syntax error)",
            re.IGNORECASE,
        ),
    ),
    # Generic / ORM syntax disclosures
    SqlEngineSignature(
        engine="Generic ORM / SQL Engine",
        pattern=re.compile(
            r"(?:Syntax error in SQL statement|org\.hibernate\.exception|javax\.persistence\.PersistenceException|"
            r"SequelizeDatabaseError|SQLSTATE\[[0-9A-Z]{5}\]|Dynamic SQL Error)",
            re.IGNORECASE,
        ),
    ),
]

ERROR_PROBES = ["'", "\"", "')", "';", "\\"]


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
                                    f"The parameter '{param_name}' generated an unhandled database error message "
                                    f"matching {sig.engine} when injected with the probe '{probe}'. "
                                    "This indicates user input is concatenated directly into SQL queries without parameterized binding, "
                                    "permitting unauthorized database exfiltration, modification, or authentication bypass."
                                ),
                                evidence=f"Injected probe: '{probe}' | Database error excerpt: {matched_text}",
                                remediation=(
                                    "Use parameterized SQL queries (Prepared Statements) or an Object-Relational Mapper (ORM) "
                                    "with strict variable binding. Disable detailed database error messages in production."
                                ),
                                owasp_tag="A03:2021-Injection",
                                cwe_id="CWE-89",
                            )
                        )
                        return findings  # Return once confirmed for this parameter to prevent redundant findings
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
        # Establish baseline response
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

            # If TRUE preserves response status and length within 5%, but FALSE causes status change or significant drop (>15%)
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
                            f"The parameter '{param_name}' exhibited differential response behavior when subjected to "
                            "Boolean logic conditions ('1'='1' vs '1'='2'). The application responded normally to TRUE "
                            "conditions while altering status code or content length on FALSE conditions, indicating query interpretation."
                        ),
                        evidence=(
                            f"Baseline length: {baseline_len}B | "
                            f"TRUE (AND 1=1) length: {len(resp_true.text)}B (HTTP {resp_true.status_code}) | "
                            f"FALSE (AND 1=2) length: {len(resp_false.text)}B (HTTP {resp_false.status_code})"
                        ),
                        remediation="Employ parameterized queries and prepared statements across all database interaction points.",
                        owasp_tag="A03:2021-Injection",
                        cwe_id="CWE-89",
                    )
                )
        except Exception:
            continue

    return findings


async def audit_sqli(
    client: httpx.AsyncClient,
    target_url: str,
    params: dict[str, str] | None = None,
) -> list[WebFinding]:
    """
    Executes both error-based and boolean-blind differential SQL injection audits.
    """
    findings: list[WebFinding] = []

    # 1. Error-based SQLi
    err_findings = await audit_error_based_sqli(client, target_url, params=params)
    findings.extend(err_findings)

    # 2. Boolean-blind SQLi (if error-based didn't already trigger)
    if not err_findings:
        bool_findings = await audit_boolean_blind_sqli(client, target_url, params=params)
        findings.extend(bool_findings)

    return findings
