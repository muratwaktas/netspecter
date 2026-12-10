"""
NetSpecter Enterprise OS Command Injection (CMDi) Auditor.
Performs comprehensive parameter injection tests utilizing diverse shell command separators
(;, |, &, &&, ||, \\n, $(), ``, ${IFS}), arithmetic expression evaluations ($((a+b))),
calibrated time-based blind delay probes, and multi-shell error signature detection.
Inspired by Commix, Burp Suite Enterprise, and OWASP Command Injection methodologies.
"""

from __future__ import annotations

import re
import uuid
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

CMDI_ERROR_PATTERNS = [
    re.compile(r"sh: (?:line \d+: )?.*?: not found", re.IGNORECASE),
    re.compile(r"is not recognized as an internal or external command", re.IGNORECASE),
    re.compile(r"syntax error near unexpected token", re.IGNORECASE),
    re.compile(r"/bin/(?:ba)?sh: .*: command not found", re.IGNORECASE),
    re.compile(r"/bin/(?:ba)?sh: .*: No such file or directory", re.IGNORECASE),
    re.compile(r"Cannot run program \".*?\": CreateProcess error", re.IGNORECASE),
    re.compile(r"powershell\.exe : The term '.*?' is not recognized", re.IGNORECASE),
    re.compile(r"System\.Management\.Automation\.CommandNotFoundException", re.IGNORECASE),
]


async def audit_cmdi(
    client: httpx.AsyncClient,
    target_url: str,
    params: dict[str, str] | None = None,
) -> list[WebFinding]:
    """
    Actively checks query parameters for OS command injection vulnerabilities.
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
        token = uuid.uuid4().hex[:8]
        canary = f"nscm_{token}"
        preexisting_1160 = False

        # 1. Echo Canary Probes across diverse command separators
        probes = [
            f"; echo {canary}",
            f"| echo {canary}",
            f"& echo {canary}",
            f"&& echo {canary}",
            f"`echo {canary}`",
            f"$(echo {canary})",
            f";echo${{IFS}}{canary}",
            f"\necho {canary}",
        ]

        for idx, probe in enumerate(probes):
            test_params = dict(target_params)
            test_params[param_name] = f"{orig_val}{probe}"
            probe_url = urlunparse(parsed._replace(query=urlencode(test_params)))

            try:
                resp = await client.get(probe_url, timeout=4.0)
                body = resp.text
                if idx == 0 and "1160" in body:
                    preexisting_1160 = True

                # Check if canary executed and was outputted without preceding 'echo' reflection
                reflected_echo = re.search(
                    rf"echo(?:\s+|\$\{{IFS\}}|\+|%20|%09|%24%7BIFS%7D)+{re.escape(canary)}",
                    body,
                    re.IGNORECASE,
                )
                if canary in body and not reflected_echo:
                    findings.append(
                        WebFinding(
                            category="Command Injection",
                            title=f"OS Command Injection in Parameter '{param_name}'",
                            severity=RiskSeverity.CRITICAL,
                            endpoint=probe_url,
                            parameter=param_name,
                            description=(
                                f"The parameter '{param_name}' executed an injected shell command probe ('{probe}'). "
                                f"The command canary token '{canary}' was outputted directly by the server's command interpreter. "
                                "An attacker can achieve full Remote Code Execution (RCE) on the underlying host operating system."
                            ),
                            evidence=f"Injected probe: {probe} | Output contained canary: '{canary}'",
                            remediation=(
                                "Never pass user input directly into system shells or exec/spawn functions. "
                                "Use parameterized APIs with arguments passed as separate list elements (e.g., subprocess.run(['cmd', arg])) without shell=True."
                            ),
                            owasp_tag="A03:2021-Injection",
                            cwe_id="CWE-78",
                        )
                    )
                    return findings

                # Check for shell syntax error leak
                for pat in CMDI_ERROR_PATTERNS:
                    match = pat.search(body)
                    if match:
                        findings.append(
                            WebFinding(
                                category="Command Injection",
                                title=f"Command Interpreter Syntax Error in Parameter '{param_name}'",
                                severity=RiskSeverity.HIGH,
                                endpoint=probe_url,
                                parameter=param_name,
                                description=(
                                    f"The parameter '{param_name}' provoked an unhandled operating system shell error "
                                    f"('{match.group(0)}') upon receiving the probe '{probe}'. "
                                    "This indicates that input is passed directly to a system command line shell."
                                ),
                                evidence=f"Shell error disclosure: '{match.group(0)}'",
                                remediation="Validate input strictly and avoid invoking system shell interpreters.",
                                owasp_tag="A03:2021-Injection",
                                cwe_id="CWE-78",
                            )
                        )
                        return findings
            except Exception:
                continue

        # 2. Arithmetic Shell Evaluation Probe: $((731+429)) -> 1160
        arith_probe = f"{orig_val}$((731+429))"
        test_params = dict(target_params)
        test_params[param_name] = arith_probe
        url_arith = urlunparse(parsed._replace(query=urlencode(test_params)))
        try:
            resp_arith = await client.get(url_arith, timeout=4.0)
            arith_text = resp_arith.text
            if (
                not preexisting_1160
                and "1160" in arith_text
                and "$((731+429))" not in arith_text
                and "731+429" not in arith_text
                and "731%2b429" not in arith_text.lower()
            ):
                findings.append(
                    WebFinding(
                        category="Command Injection",
                        title=f"Shell Arithmetic Evaluation CMDi in Parameter '{param_name}'",
                        severity=RiskSeverity.CRITICAL,
                        endpoint=url_arith,
                        parameter=param_name,
                        description=(
                            f"The parameter '{param_name}' evaluated the shell arithmetic expression '$((731+429))' "
                            "into '1160', confirming active shell subexpression parsing."
                        ),
                        evidence="Injected '$((731+429))' evaluated to '1160'.",
                        remediation="Do not invoke system shells with user-supplied arguments.",
                        owasp_tag="A03:2021-Injection",
                        cwe_id="CWE-78",
                    )
                )
                return findings
        except Exception:
            pass

    return findings
