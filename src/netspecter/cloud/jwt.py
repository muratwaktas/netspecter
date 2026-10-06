"""
NetSpecter JWT (JSON Web Token) Security & Cryptographic Integrity Auditor.
Analyzes tokens for critical architectural flaws including the 'none' algorithm exploit,
weak HMAC secrets crackable via dictionary attacks, missing signature verification,
expired timestamps, and sensitive PII / credential disclosures in payload claims.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import time
from typing import Any

from netspecter.cloud.models import CloudFinding, CloudFindingType, CloudProvider
from netspecter.core.models import RiskSeverity

logger = logging.getLogger("netspecter.cloud.jwt")

# High-frequency dictionary list of default and weak HMAC secret keys
COMMON_HMAC_SECRETS = [
    "secret",
    "password",
    "jwt",
    "admin",
    "123456",
    "12345678",
    "test",
    "key",
    "token",
    "secretkey",
    "supersecret",
    "development",
    "dev",
    "staging",
    "production",
    "app",
    "auth",
    "default",
    "root",
    "changeme",
    "qwerty",
    "welcome",
    "session",
    "private",
]

SENSITIVE_CLAIM_PATTERNS = [
    re.compile(r"pass(word)?", re.IGNORECASE),
    re.compile(r"secret", re.IGNORECASE),
    re.compile(r"api[_-]?key", re.IGNORECASE),
    re.compile(r"private[_-]?key", re.IGNORECASE),
    re.compile(r"ssn|social[_-]?security", re.IGNORECASE),
    re.compile(r"credit[_-]?card", re.IGNORECASE),
    re.compile(r"access[_-]?token", re.IGNORECASE),
]


class JwtSecurityAuditor:
    """Audits JSON Web Tokens for critical signature and security misconfigurations."""

    @staticmethod
    def _base64url_decode(payload_str: str) -> bytes:
        """Decode a Base64URL-encoded string into raw bytes, handling padding automatically."""
        rem = len(payload_str) % 4
        if rem > 0:
            payload_str += "=" * (4 - rem)
        return base64.urlsafe_b64decode(payload_str)

    @staticmethod
    def _base64url_encode(data: bytes) -> str:
        """Encode raw bytes into a Base64URL string without trailing '=' padding."""
        return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")

    @classmethod
    def parse_token(
        cls, token: str
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None, str | None]:
        """
        Parse raw JWT token into (header, payload, signature, signing_input).
        Returns (None, None, None, None) if format is invalid.
        """
        clean_token = token.strip()
        parts = clean_token.split(".")
        if len(parts) < 2 or len(parts) > 3:
            return None, None, None, None

        raw_header = parts[0]
        raw_payload = parts[1]
        signature = parts[2] if len(parts) == 3 else ""
        signing_input = f"{raw_header}.{raw_payload}"

        try:
            header_json = json.loads(
                cls._base64url_decode(raw_header).decode("utf-8", errors="replace")
            )
            payload_json = json.loads(
                cls._base64url_decode(raw_payload).decode("utf-8", errors="replace")
            )
            return header_json, payload_json, signature, signing_input
        except Exception as e:
            logger.debug("Failed to decode token segments: %s", e)
            return None, None, None, None

    @classmethod
    def crack_hmac_secret(
        cls, signing_input: str, target_sig_b64: str, alg: str = "HS256"
    ) -> str | None:
        """
        Attempt to identify weak HMAC secret key via dictionary attack.
        Supports HS256, HS384, and HS512.
        """
        hash_func = {
            "HS256": hashlib.sha256,
            "HS384": hashlib.sha384,
            "HS512": hashlib.sha512,
        }.get(alg.upper(), hashlib.sha256)

        try:
            target_sig = cls._base64url_decode(target_sig_b64)
        except Exception:
            return None

        for candidate in COMMON_HMAC_SECRETS:
            computed_mac = hmac.new(
                candidate.encode("utf-8"),
                signing_input.encode("ascii"),
                hash_func,
            ).digest()
            if hmac.compare_digest(computed_mac, target_sig):
                return candidate

        return None

    def audit_token(self, token: str, asset_name: str = "JWT Token") -> list[CloudFinding]:
        """
        Perform comprehensive security audit on a single JWT token.

        Checks:
        1. 'none' algorithm bypass
        2. Missing signature
        3. Weak HMAC dictionary key
        4. Expired token timestamp (exp claim)
        5. Sensitive credentials or PII in payload claims
        """
        findings: list[CloudFinding] = []
        header, payload, signature, signing_input = self.parse_token(token)

        if not header or not payload:
            return findings

        alg = str(header.get("alg", "")).strip()

        # 1. Critical: Alg "none" or empty algorithm vulnerability (CVE-2015-9235 pattern)
        if alg.lower() == "none" or alg == "":
            findings.append(
                CloudFinding(
                    finding_type=CloudFindingType.JWT_SECURITY_FLAW,
                    provider=CloudProvider.GENERIC,
                    title="Insecure JWT Algorithm: 'none' Accepted",
                    severity=RiskSeverity.CRITICAL,
                    target_asset=asset_name,
                    description=(
                        "The JWT header specifies the 'none' algorithm, allowing unauthenticated attackers "
                        "to tamper with user roles, privileges (e.g. admin: true), and claim data without a valid signature."
                    ),
                    evidence=f"Header: {json.dumps(header)} | Alg: '{alg}'",
                    remediation="Explicitly reject tokens with 'alg: none' and enforce strong cryptographic algorithms (RS256, ES256, or strong HS256).",
                    cwe_id="CWE-347",
                )
            )

        # 2. Missing signature component
        if not signature and alg.lower() != "none":
            findings.append(
                CloudFinding(
                    finding_type=CloudFindingType.JWT_SECURITY_FLAW,
                    provider=CloudProvider.GENERIC,
                    title="Unsigned JWT Token in Production",
                    severity=RiskSeverity.HIGH,
                    target_asset=asset_name,
                    description="The JWT token specifies a cryptographic algorithm in its header but contains an empty signature block.",
                    evidence=f"Header: {json.dumps(header)} | Signature is empty.",
                    remediation="Reject any token where the signature segment is absent.",
                    cwe_id="CWE-345",
                )
            )

        # 3. Weak HMAC secret dictionary attack (HS256 / HS384 / HS512)
        if alg.upper() in ("HS256", "HS384", "HS512") and signature and signing_input:
            cracked_secret = self.crack_hmac_secret(signing_input, signature, alg)
            if cracked_secret:
                findings.append(
                    CloudFinding(
                        finding_type=CloudFindingType.JWT_SECURITY_FLAW,
                        provider=CloudProvider.GENERIC,
                        title=f"Weak HMAC Secret Cracked: '{cracked_secret}'",
                        severity=RiskSeverity.CRITICAL,
                        target_asset=asset_name,
                        description=(
                            f"The token's signature was verified using a trivially guessable dictionary secret ('{cracked_secret}'). "
                            "Attackers can forge arbitrary valid authentication tokens and escalate privileges to any account."
                        ),
                        evidence=f"Algorithm: {alg} | Recovered Secret: '{cracked_secret}'",
                        remediation="Rotate HMAC secret key immediately to a cryptographically secure random value with at least 256 bits of entropy.",
                        cwe_id="CWE-521",
                    )
                )

        # 4. Expired token check (exp claim)
        exp = payload.get("exp")
        if isinstance(exp, (int, float)):
            now = time.time()
            if exp < now:
                elapsed_seconds = int(now - exp)
                findings.append(
                    CloudFinding(
                        finding_type=CloudFindingType.JWT_SECURITY_FLAW,
                        provider=CloudProvider.GENERIC,
                        title="Expired JWT Token in Use",
                        severity=RiskSeverity.MEDIUM,
                        target_asset=asset_name,
                        description=f"The token 'exp' claim is in the past (expired {elapsed_seconds} seconds ago).",
                        evidence=f"exp: {exp} | current_time: {int(now)} | diff: -{elapsed_seconds}s",
                        remediation="Enforce strict expiration validation and reject tokens past their 'exp' lifecycle.",
                        cwe_id="CWE-613",
                    )
                )

        # 5. Sensitive credentials or PII disclosure in claims
        disclosed_claims: list[str] = []
        for key, val in payload.items():
            for pat in SENSITIVE_CLAIM_PATTERNS:
                if pat.search(key):
                    disclosed_claims.append(f"{key}={val}")
                    break

        if disclosed_claims:
            findings.append(
                CloudFinding(
                    finding_type=CloudFindingType.JWT_SECURITY_FLAW,
                    provider=CloudProvider.GENERIC,
                    title="Sensitive Credentials Disclosed in JWT Payload",
                    severity=RiskSeverity.HIGH,
                    target_asset=asset_name,
                    description=(
                        "JWT tokens are merely Base64URL-encoded (not encrypted). Sensitive data stored in claims "
                        "is readable by anyone in possession of the token (clients, proxies, logs)."
                    ),
                    evidence=f"Sensitive Claims Identified: {', '.join(disclosed_claims[:5])}",
                    remediation="Never store passwords, secrets, or confidential PII inside unencrypted JWT claims.",
                    cwe_id="CWE-312",
                )
            )

        return findings

    def extract_and_audit(self, text_or_headers: str) -> list[CloudFinding]:
        """
        Regex extract candidate JWT tokens from raw HTTP response headers, cookies, or strings,
        and audit each detected token.
        """
        # JWT pattern: eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)?
        jwt_pattern = re.compile(
            r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]*)?"
        )
        matches = jwt_pattern.findall(text_or_headers)

        findings: list[CloudFinding] = []
        for idx, token_match in enumerate(set(matches), start=1):
            findings.extend(self.audit_token(token_match, asset_name=f"Extracted Token #{idx}"))
        return findings
