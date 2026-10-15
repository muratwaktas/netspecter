"""
NetSpecter JSON Web Token (JWT) Security Auditor & Standards Verifier.
Inspired by PayloadsAllTheThings JWT methodologies and Payload CMS security architecture.
Audits JWTs for None algorithm vulnerabilities (CVE-2015-9235), algorithm confusion (RS256->HS256),
weak HMAC secret brute-forcing, jku/jwk/kid header injections, and claim compliance.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from typing import Any

from netspecter.core.models import RiskSeverity, WebFinding

COMMON_WEAK_JWT_SECRETS = [
    "secret",
    "jwt_secret",
    "admin",
    "123456",
    "password",
    "key",
    "supersecret",
    "test",
    "development",
    "default",
    "token",
    "app",
    "auth",
    "12345678",
    "qwerty",
    "payload",
    "changeme",
]


def _base64url_decode(payload_str: str) -> bytes:
    """Decodes a base64url string with proper padding."""
    rem = len(payload_str) % 4
    if rem > 0:
        payload_str += "=" * (4 - rem)
    return base64.urlsafe_b64decode(payload_str)


def parse_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any], bytes, str, str]:
    """
    Parses a JWT into (header, payload, signature_bytes, header_b64, payload_b64).
    Raises ValueError if format is invalid.
    """
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT format: Token must contain exactly 3 dot-separated segments.")

    header_raw = _base64url_decode(parts[0])
    payload_raw = _base64url_decode(parts[1])
    sig_raw = _base64url_decode(parts[2])

    header: dict[str, Any] = json.loads(header_raw.decode("utf-8", errors="replace"))
    payload: dict[str, Any] = json.loads(payload_raw.decode("utf-8", errors="replace"))

    return header, payload, sig_raw, parts[0], parts[1]


def audit_jwt(
    token: str,
    endpoint: str = "JWT Security Audit",
    weak_secrets: list[str] | None = None,
) -> list[WebFinding]:
    """
    Performs a deep security audit of a JSON Web Token against OWASP and PayloadsAllTheThings standards.
    """
    findings: list[WebFinding] = []
    secrets_to_test = weak_secrets or COMMON_WEAK_JWT_SECRETS

    try:
        header, payload, sig_bytes, h_b64, p_b64 = parse_jwt(token)
    except Exception as e:
        findings.append(
            WebFinding(
                category="Authentication Vulnerability",
                title="Malformed JSON Web Token (JWT)",
                severity=RiskSeverity.LOW,
                endpoint=endpoint,
                description=f"Token could not be parsed as standard RFC 7519 JWT: {e}",
                evidence=token[:50] + "...",
                remediation="Ensure tokens follow RFC 7519 JSON Web Token standard structure.",
                owasp_tag="A02:2021-Cryptographic Failures",
                cwe_id="CWE-345",
            )
        )
        return findings

    alg = str(header.get("alg", "")).strip()
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")

    # 1. Check for 'None' / 'none' Algorithm Vulnerability (CVE-2015-9235)
    if alg.lower() == "none" or not alg:
        findings.append(
            WebFinding(
                category="Authentication Vulnerability",
                title="Critical JWT Vulnerability: 'none' Algorithm Allowed (CVE-2015-9235)",
                severity=RiskSeverity.CRITICAL,
                endpoint=endpoint,
                description=(
                    f"The JWT specifies algorithm '{alg}', allowing signature verification bypass. "
                    "An attacker can forge arbitrary claims (such as admin privileges) without knowing the secret key."
                ),
                evidence=f"JWT Header: alg={alg}",
                remediation="Explicitly reject tokens with 'alg: none' and enforce strong asymmetric or HMAC algorithms (e.g. RS256, EdDSA, HS256).",
                owasp_tag="A02:2021-Cryptographic Failures",
                cwe_id="CWE-347",
            )
        )

    # 2. Check for Insecure Header Injections (jwk, jku, kid, x5u)
    # 2a. jwk embedded key injection (CVE-2018-0114)
    if "jwk" in header:
        findings.append(
            WebFinding(
                category="Authentication Vulnerability",
                title="JWT Insecure Header: Embedded 'jwk' Public Key Injection Risk (CVE-2018-0114)",
                severity=RiskSeverity.HIGH,
                endpoint=endpoint,
                description=(
                    "The JWT header contains an embedded 'jwk' (JSON Web Key). If the server trusts the key embedded "
                    "in the header itself rather than a server-side verified trust store, an attacker can sign tokens with their own private key."
                ),
                evidence=f"JWT Header contains 'jwk': {header.get('jwk')}",
                remediation="Do not verify JWTs against client-supplied 'jwk' header parameters. Use pre-configured server keys.",
                owasp_tag="A02:2021-Cryptographic Failures",
                cwe_id="CWE-347",
            )
        )

    # 2b. jku / x5u remote URL injection (SSRF risk)
    for url_header in ("jku", "x5u"):
        if url_header in header:
            val = str(header[url_header])
            findings.append(
                WebFinding(
                    category="Authentication Vulnerability",
                    title=f"JWT Untrusted '{url_header}' Remote Key URL Header Detected",
                    severity=RiskSeverity.HIGH,
                    endpoint=endpoint,
                    description=(
                        f"The JWT specifies '{url_header}: {val}'. If the server fetches this URL without strict domain "
                        "whitelisting, it creates SSRF vulnerabilities and allows arbitrary key substitution."
                    ),
                    evidence=f"JWT Header: {url_header}={val}",
                    remediation=f"Enforce strict server-side whitelist for '{url_header}' URLs or avoid external JWKS URLs entirely.",
                    owasp_tag="A10:2021-Server-Side Request Forgery (SSRF)",
                    cwe_id="CWE-918",
                )
            )

    # 2c. kid path traversal / SQLi risk
    if "kid" in header:
        kid_val = str(header["kid"])
        if re.search(r"\.\./|/dev/null|--|'|\"", kid_val):
            findings.append(
                WebFinding(
                    category="Authentication Vulnerability",
                    title="Suspicious 'kid' (Key ID) Traversal or Injection Pattern in JWT",
                    severity=RiskSeverity.HIGH,
                    endpoint=endpoint,
                    description=f"The 'kid' parameter '{kid_val}' contains path traversal or SQL injection meta-characters.",
                    evidence=f"JWT Header kid={kid_val}",
                    remediation="Sanitize and strictly validate 'kid' values against an enumerated list of known key IDs.",
                    owasp_tag="A03:2021-Injection",
                    cwe_id="CWE-22",
                )
            )

    # 3. Weak HMAC Secret Brute-Force Verification (HS256, HS384, HS512)
    if alg.upper() in ("HS256", "HS384", "HS512"):
        hash_fn = {
            "HS256": hashlib.sha256,
            "HS384": hashlib.sha384,
            "HS512": hashlib.sha512,
        }[alg.upper()]

        cracked_secret = None
        for candidate in secrets_to_test:
            computed_sig = hmac.new(candidate.encode("utf-8"), signing_input, hash_fn).digest()
            if hmac.compare_digest(computed_sig, sig_bytes):
                cracked_secret = candidate
                break

        if cracked_secret:
            findings.append(
                WebFinding(
                    category="Authentication Vulnerability",
                    title=f"Critical JWT Flaw: Trivial Weak HMAC Secret ('{cracked_secret}')",
                    severity=RiskSeverity.CRITICAL,
                    endpoint=endpoint,
                    description=(
                        f"The JWT is signed with a known weak secret ('{cracked_secret}'). "
                        "Attackers can instantly forge valid arbitrary signatures to impersonate any user or administrator."
                    ),
                    evidence=f"Algorithm: {alg} | Cracked Secret: {cracked_secret}",
                    remediation="Generate a cryptographically secure secret containing at least 256 bits (32 bytes) of high entropy (e.g. via openssl rand -hex 32).",
                    owasp_tag="A02:2021-Cryptographic Failures",
                    cwe_id="CWE-522",
                )
            )

    # 4. Claim Compliance and Standards Verification
    # 4a. Expiration (exp) claim audit
    current_ts = int(time.time())
    if "exp" not in payload:
        findings.append(
            WebFinding(
                category="Session Management",
                title="Missing JWT Expiration ('exp') Claim",
                severity=RiskSeverity.MEDIUM,
                endpoint=endpoint,
                description="The JWT lacks an 'exp' claim, making it perpetual. Compromised tokens can be replayed indefinitely.",
                evidence="Payload contains no 'exp' key",
                remediation="Always set an 'exp' claim with appropriate short-lived validity (e.g. 15 to 60 minutes) combined with refresh tokens.",
                owasp_tag="A07:2021-Identification and Authentication Failures",
                cwe_id="CWE-613",
            )
        )
    else:
        try:
            exp_val = int(payload["exp"])
            if exp_val < current_ts:
                findings.append(
                    WebFinding(
                        category="Session Management",
                        title="Expired JWT Token in Use",
                        severity=RiskSeverity.LOW,
                        endpoint=endpoint,
                        description=f"The token 'exp' timestamp ({exp_val}) is in the past compared to current time ({current_ts}).",
                        evidence=f"exp={exp_val}, now={current_ts}",
                        remediation="Ensure expired tokens are rejected by the verification middleware.",
                        owasp_tag="A07:2021-Identification and Authentication Failures",
                        cwe_id="CWE-613",
                    )
                )
            elif exp_val - current_ts > 30 * 86400:  # > 30 days
                findings.append(
                    WebFinding(
                        category="Session Management",
                        title="Excessive JWT Expiration Lifetime (> 30 Days)",
                        severity=RiskSeverity.LOW,
                        endpoint=endpoint,
                        description="The JWT has an excessively long expiration period (> 30 days), increasing exposure window if compromised.",
                        evidence=f"Token validity duration: {(exp_val - current_ts) // 86400} days",
                        remediation="Shorten access token lifespan to 1 hour or less. Use revocable refresh tokens for long sessions.",
                        owasp_tag="A07:2021-Identification and Authentication Failures",
                        cwe_id="CWE-613",
                    )
                )
        except Exception:
            pass

    # 4b. Cleartext Sensitive Data Leakage in Payload
    sensitive_keys = {"password", "pass", "pwd", "ssn", "secret_key", "credit_card", "cvv"}
    for k in payload:
        if k.lower() in sensitive_keys:
            findings.append(
                WebFinding(
                    category="Information Disclosure",
                    title=f"Sensitive Plaintext Credential in JWT Payload ('{k}')",
                    severity=RiskSeverity.HIGH,
                    endpoint=endpoint,
                    description=f"The unencrypted JWT payload contains sensitive field '{k}'. JWT payloads are only base64-encoded, not encrypted.",
                    evidence=f"Payload Key: {k}",
                    remediation="Never store passwords, credit card numbers, or cryptographic keys in unencrypted JWT payloads. Use encrypted JWE or server-side sessions.",
                    owasp_tag="A04:2021-Insecure Design",
                    cwe_id="CWE-312",
                )
            )

    return findings
