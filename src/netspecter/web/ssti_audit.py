"""
NetSpecter Server-Side Template Injection (SSTI) Auditor & Engine Classifier.
Inspired by PayloadsAllTheThings SSTI detection tree and safe verification guidelines.
Uses non-destructive mathematical evaluation (e.g. 7*7 -> 49, 7*'7' -> 7777777)
to detect and classify template engines (Jinja2, Twig, Freemarker, Smarty, ERB, Pebble, Thymeleaf).
"""

from __future__ import annotations

from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

# Safe arithmetic probes paired with expected evaluated substrings
BENIGN_SSTI_PROBES = [
    # (probe_payload, expected_evaluated_text, engine_family, description)
    (
        "{{7*7}}",
        "49",
        "Jinja2 / Twig / Django",
        "Standard double-curly bracket template syntax evaluated 7*7 to 49.",
    ),
    (
        "${7*7}",
        "49",
        "Freemarker / Spring EL / Velocity / Mako",
        "Dollar-bracket interpolation syntax evaluated 7*7 to 49.",
    ),
    (
        "<%= 7*7 %>",
        "49",
        "ERB (Ruby) / EJS (JavaScript)",
        "ASP/ERB style template tag evaluated 7*7 to 49.",
    ),
    (
        "#{7*7}",
        "49",
        "Ruby Interpolation / Pebble / Thymeleaf",
        "Hash-bracket interpolation evaluated 7*7 to 49.",
    ),
    (
        "*{7*7}",
        "49",
        "Spring Thymeleaf Expression",
        "Thymeleaf star-expression evaluated 7*7 to 49.",
    ),
    (
        "{{7*'7'}}",
        "7777777",
        "Jinja2 (Python String Multiplication)",
        "String repetition evaluated '7' * 7 to '7777777' confirming Python Jinja2 engine.",
    ),
]


async def audit_ssti(
    client: httpx.AsyncClient,
    target_url: str,
    params: dict[str, str] | None = None,
) -> list[WebFinding]:
    """
    Audits a web endpoint and its query parameters for Server-Side Template Injection (SSTI)
    using benign arithmetic probes and PayloadsAllTheThings classification logic.
    """
    findings: list[WebFinding] = []
    parsed = urlparse(target_url)

    # Extract query parameters from URL or use provided params
    current_params: dict[str, list[str]] = parse_qs(parsed.query)
    if params:
        for k, v in params.items():
            current_params[k] = [v]

    if not current_params:
        return findings

    # Fetch baseline response
    try:
        baseline_resp = await client.get(target_url, timeout=4.0)
        baseline_text = baseline_resp.text
    except Exception:
        return findings

    for param_name in current_params:
        for probe, expected_result, engine_name, desc in BENIGN_SSTI_PROBES:
            # Skip if expected result (e.g. "49") was already in baseline text
            # unless the baseline already had it, in which case we check count increase
            baseline_count = baseline_text.count(expected_result)

            # Construct mutated URL
            test_params = dict(current_params)
            test_params[param_name] = [probe]
            # Flatten for urlencode
            query_str = urlencode({k: v[0] for k, v in test_params.items()})
            mutated_url = urlunparse(
                (
                    parsed.scheme,
                    parsed.netloc,
                    parsed.path,
                    parsed.params,
                    query_str,
                    parsed.fragment,
                )
            )

            try:
                resp = await client.get(mutated_url, timeout=4.0)
                resp_text = resp.text

                # Check if raw probe reflected verbatim (which would indicate reflected XSS or simple echo, not SSTI)
                raw_probe_reflected = probe in resp_text

                # Check if evaluated result appears
                new_count = resp_text.count(expected_result)
                if not raw_probe_reflected and new_count > baseline_count:
                    findings.append(
                        WebFinding(
                            category="Server-Side Template Injection (SSTI)",
                            title=f"Server-Side Template Injection Detected in '{param_name}' ({engine_name})",
                            severity=RiskSeverity.CRITICAL,
                            endpoint=target_url,
                            description=(
                                f"Input parameter '{param_name}' evaluated injected template syntax '{probe}' into "
                                f"'{expected_result}', identifying an active {engine_name} template engine. {desc}"
                            ),
                            evidence=(
                                f"Parameter: {param_name}={probe} -> Response evaluated to '{expected_result}' "
                                f"(baseline count: {baseline_count}, probe count: {new_count})"
                            ),
                            remediation=(
                                "Never concatenate unvalidated user input into template strings. "
                                "Use logic-less templates (e.g. Mustache) or pass user input strictly as template context variables. "
                                "Enable template engine sandboxing where supported."
                            ),
                            owasp_tag="A03:2021-Injection",
                            cwe_id="CWE-1336",
                        )
                    )
                    # Once a parameter is confirmed vulnerable, break probe loop for this param
                    break
            except Exception:
                continue

    return findings
