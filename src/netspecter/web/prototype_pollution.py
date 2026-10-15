"""
NetSpecter Prototype Pollution & Object Injection Auditor.
Detects client-side and server-side Prototype Pollution and unsafe object merge vulnerabilities,
inspired by PayloadsAllTheThings patterns and modern Node.js/JavaScript security standards.
"""

from __future__ import annotations

import copy
from typing import Any

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

PROTOTYPE_POLLUTION_KEYS = {"__proto__", "constructor", "prototype"}


def audit_json_keys(obj: Any, current_path: str = "$") -> list[dict[str, str]]:
    """
    Recursively inspects a JSON data structure for dangerous prototype pollution keys.

    Returns:
        List of issues found with key name, JSON path, and explanation.
    """
    issues: list[dict[str, str]] = []

    if isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k).strip()
            path = f"{current_path}.{key_str}"
            if key_str in PROTOTYPE_POLLUTION_KEYS:
                issues.append(
                    {
                        "key": key_str,
                        "path": path,
                        "reason": f"Dangerous property '{key_str}' detected which may alter Object prototype.",
                    }
                )
            if isinstance(v, (dict, list)):
                issues.extend(audit_json_keys(v, path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            path = f"{current_path}[{idx}]"
            if isinstance(item, (dict, list)):
                issues.extend(audit_json_keys(item, path))

    return issues


def sanitize_json_object(obj: Any) -> Any:
    """
    Safely sanitizes a JSON data structure by recursively stripping out all
    prototype pollution keys (__proto__, constructor, prototype).
    """
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k).strip()
            if key_str in PROTOTYPE_POLLUTION_KEYS:
                continue
            cleaned[key_str] = sanitize_json_object(v)
        return cleaned
    elif isinstance(obj, list):
        return [sanitize_json_object(item) for item in obj]
    return copy.deepcopy(obj)


async def audit_endpoint_prototype_pollution(
    client: httpx.AsyncClient,
    target_url: str,
    method: str = "POST",
) -> list[WebFinding]:
    """
    Actively checks if a JSON endpoint recursively merges payload properties
    into prototypes using a non-destructive, safe canary key.
    """
    findings: list[WebFinding] = []
    canary_key = "__netspecter_canary__"
    canary_val = "probe_active_49"

    probe_payload = {
        "__proto__": {
            canary_key: canary_val,
        },
        "constructor": {
            "prototype": {
                canary_key: canary_val,
            }
        },
    }

    try:
        if method.upper() == "POST":
            resp = await client.post(target_url, json=probe_payload, timeout=4.0)
        elif method.upper() == "PUT":
            resp = await client.put(target_url, json=probe_payload, timeout=4.0)
        elif method.upper() == "PATCH":
            resp = await client.patch(target_url, json=probe_payload, timeout=4.0)
        else:
            return findings

        # Check if the canary reflected in unexpected locations or altered schema response
        if resp.status_code in (200, 201) and canary_val in resp.text:
            # Check if it was merely reflected or if key was processed
            if f'"{canary_key}"' in resp.text or f"'{canary_key}'" in resp.text:
                findings.append(
                    WebFinding(
                        category="Prototype Pollution",
                        title="Possible Prototype Pollution / Insecure Object Merge",
                        severity=RiskSeverity.HIGH,
                        endpoint=target_url,
                        description=(
                            "The endpoint accepted and processed a JSON payload containing '__proto__' or 'constructor.prototype'. "
                            "In JavaScript runtimes (Node.js, Express, Fastify), unvalidated recursive object merges can pollute "
                            "the global Object prototype, leading to Remote Code Execution, Denial of Service, or Authorization Bypass."
                        ),
                        evidence=f"HTTP {resp.status_code} - Injected canary '{canary_key}' was processed and reflected.",
                        remediation=(
                            "Reject or sanitize JSON objects containing '__proto__', 'constructor', or 'prototype' keys. "
                            "Use Object.create(null) for dictionary objects or freeze the prototype using Object.freeze(Object.prototype)."
                        ),
                        owasp_tag="A03:2021-Injection",
                        cwe_id="CWE-1321",
                    )
                )
    except Exception:
        pass

    return findings
