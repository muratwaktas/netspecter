"""
Unit tests for NetSpecter JWT Security Auditor.
Tests detection of 'none' algorithm (CVE-2015-9235), weak HMAC secrets,
jwk/jku/kid header injections, and claim compliance.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

from netspecter.core.models import RiskSeverity
from netspecter.web.jwt_audit import audit_jwt


def _make_jwt(header: dict, payload: dict, secret: str | None = None) -> str:
    """Helper to craft test JWT strings."""

    def _b64url(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    h_bytes = json.dumps(header).encode("utf-8")
    p_bytes = json.dumps(payload).encode("utf-8")

    h_b64 = _b64url(h_bytes)
    p_b64 = _b64url(p_bytes)
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")

    if secret and header.get("alg", "").upper() == "HS256":
        sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        sig_b64 = _b64url(sig)
    else:
        sig_b64 = ""

    return f"{h_b64}.{p_b64}.{sig_b64}"


def test_jwt_none_algorithm_cve_2015_9235() -> None:
    token = _make_jwt(
        {"alg": "none", "typ": "JWT"}, {"user": "admin", "exp": int(time.time()) + 3600}
    )
    findings = audit_jwt(token)
    assert any("none" in f.title.lower() for f in findings)
    crit = [f for f in findings if f.severity == RiskSeverity.CRITICAL]
    assert len(crit) >= 1
    assert "CVE-2015-9235" in crit[0].title


def test_jwt_weak_hmac_secret_bruteforce() -> None:
    token = _make_jwt(
        {"alg": "HS256", "typ": "JWT"},
        {"user": "alice", "role": "admin", "exp": int(time.time()) + 1800},
        secret="secret",
    )
    findings = audit_jwt(token)
    cracked = [f for f in findings if "Trivial Weak HMAC Secret" in f.title]
    assert len(cracked) == 1
    assert cracked[0].evidence is not None and "secret" in cracked[0].evidence


def test_jwt_insecure_header_injections() -> None:
    # 1. jwk key injection
    jwk_token = _make_jwt(
        {"alg": "RS256", "typ": "JWT", "jwk": {"kty": "RSA", "n": "xyz"}},
        {"sub": "123", "exp": int(time.time()) + 3600},
    )
    findings = audit_jwt(jwk_token)
    assert any("jwk" in f.title.lower() for f in findings)

    # 2. jku SSRF header
    jku_token = _make_jwt(
        {"alg": "RS256", "typ": "JWT", "jku": "http://169.254.169.254/jwks.json"},
        {"sub": "123", "exp": int(time.time()) + 3600},
    )
    findings = audit_jwt(jku_token)
    assert any("jku" in f.title.lower() for f in findings)

    # 3. kid path traversal
    kid_token = _make_jwt(
        {"alg": "HS256", "typ": "JWT", "kid": "../../dev/null"},
        {"sub": "123", "exp": int(time.time()) + 3600},
    )
    findings = audit_jwt(kid_token)
    assert any("kid" in f.title.lower() for f in findings)


def test_jwt_claim_hygiene() -> None:
    # Missing exp and cleartext password
    bad_claim_token = _make_jwt(
        {"alg": "HS256", "typ": "JWT"},
        {"username": "admin", "password": "SuperSecretPassword123!"},
        secret="A_Very_Long_Random_And_Secure_Key_That_Cannot_Be_Cracked_1234567890!",
    )
    findings = audit_jwt(bad_claim_token)
    assert any("Missing JWT Expiration" in f.title for f in findings)
    assert any("Sensitive Plaintext Credential" in f.title for f in findings)


def test_jwt_malformed_token() -> None:
    findings = audit_jwt("not.a.valid.jwt.token.with.many.dots")
    assert len(findings) == 1
    assert "Malformed" in findings[0].title
