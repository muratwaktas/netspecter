"""
NetSpecter Enterprise WebSocket Security Auditor.
Detects Cross-Site WebSocket Hijacking (CSWSH), unvalidated Origin handshakes,
insecure plaintext WebSocket transport (ws://), and WebSocket upgrade misconfigurations
in accordance with RFC 6455 and OWASP Top 10 A01:2021 (Broken Access Control).
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
from urllib.parse import urljoin, urlparse

import httpx

from netspecter.core.models import RiskSeverity, WebFinding

logger = logging.getLogger("netspecter.web.websocket_audit")

# RFC 6455 GUID for WebSocket Handshake verification
WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

DEFAULT_WS_CANDIDATE_PATHS: list[str] = [
    "",  # Probe the URL itself in case it's a dedicated WS path
    "/ws",
    "/websocket",
    "/socket.io/?EIO=4&transport=websocket",
    "/cable",
    "/hub",
    "/graphql",
    "/api/ws",
    "/ws/v1",
    "/live",
    "/stream",
]


def generate_websocket_key() -> str:
    """Generates an RFC 6455 compliant 16-byte base64-encoded Sec-WebSocket-Key."""
    return base64.b64encode(os.urandom(16)).decode("ascii")


def compute_websocket_accept(key: str) -> str:
    """Calculates the expected RFC 6455 Sec-WebSocket-Accept token for a given key."""
    combined = (key + WS_MAGIC_GUID).encode("ascii")
    return base64.b64encode(hashlib.sha1(combined).digest()).decode("ascii")


def _is_valid_ws_handshake(resp: httpx.Response, sent_key: str) -> bool:
    """Checks whether the response represents an accepted WebSocket upgrade."""
    if resp.status_code == 101:
        return True

    # Some reverse proxies or mock backends return 200 with Sec-WebSocket-Accept
    accept_hdr = resp.headers.get("sec-websocket-accept", "").strip()
    if accept_hdr and accept_hdr == compute_websocket_accept(sent_key):
        return True

    # Check connection / upgrade headers
    conn = resp.headers.get("connection", "").lower()
    upgrade = resp.headers.get("upgrade", "").lower()
    if "upgrade" in conn and upgrade == "websocket":
        return True

    return False


async def audit_websocket_endpoint(
    client: httpx.AsyncClient,
    target_url: str,
    custom_paths: list[str] | None = None,
) -> list[WebFinding]:
    """
    Audits a web target or specific WebSocket endpoint for Cross-Site WebSocket Hijacking (CSWSH)
    and insecure transport configurations.
    """
    findings: list[WebFinding] = []
    parsed = urlparse(target_url)

    # 1. Audit Insecure Transport (ws:// or unencrypted http:// on public domains)
    scheme = parsed.scheme.lower()
    hostname = parsed.hostname or "localhost"
    is_plaintext = scheme in ("http", "ws")
    is_local = hostname in ("localhost", "127.0.0.1", "::1")

    # Determine base origin for legitimate handshake
    legit_scheme = "https" if scheme in ("https", "wss") else "http"
    legit_origin = f"{legit_scheme}://{parsed.netloc}"

    # Determine candidate endpoints to probe
    paths_to_probe = custom_paths if custom_paths is not None else DEFAULT_WS_CANDIDATE_PATHS

    # If target_url already contains a path like /ws or /socket, probe that URL primarily
    if parsed.path and parsed.path not in ("", "/"):
        paths_to_probe = [""] + [p for p in paths_to_probe if p != ""]

    confirmed_ws_endpoints: set[str] = set()

    for path in paths_to_probe:
        probe_url = urljoin(target_url, path) if path else target_url
        if probe_url in confirmed_ws_endpoints:
            continue

        try:
            ws_key = generate_websocket_key()
            legit_headers = {
                "Upgrade": "websocket",
                "Connection": "Upgrade",
                "Sec-WebSocket-Key": ws_key,
                "Sec-WebSocket-Version": "13",
                "Origin": legit_origin,
            }

            resp_legit = await client.get(probe_url, headers=legit_headers)

            # Check if this endpoint responds as a WebSocket service
            if not _is_valid_ws_handshake(resp_legit, ws_key):
                continue

            confirmed_ws_endpoints.add(probe_url)

            # Flag cleartext transport if public
            if is_plaintext and not is_local:
                findings.append(
                    WebFinding(
                        title="Insecure Plaintext WebSocket Transport (ws://)",
                        severity=RiskSeverity.MEDIUM,
                        category="WebSockets",
                        cwe_id="CWE-319",
                        owasp_tag="A02:2021-Cryptographic Failures",
                        description=(
                            f"The WebSocket service at '{probe_url}' allows unencrypted plaintext connections (ws://). "
                            "Unencrypted WebSocket frames can be sniffed or modified by an attacker on the same local network "
                            "or along the routing path."
                        ),
                        endpoint=probe_url,
                        evidence=f"WebSocket handshake accepted over {scheme.upper()}: Status {resp_legit.status_code}",
                        remediation=(
                            "Enforce TLS encryption for all WebSocket connections (wss://). Redirect or reject all plaintext "
                            "ws:// upgrade attempts."
                        ),
                    )
                )

            # 2. Test Cross-Site WebSocket Hijacking (CSWSH) - Untrusted Origin
            evil_origin = "https://evil-attacker.corp"
            evil_key = generate_websocket_key()
            evil_headers = {
                "Upgrade": "websocket",
                "Connection": "Upgrade",
                "Sec-WebSocket-Key": evil_key,
                "Sec-WebSocket-Version": "13",
                "Origin": evil_origin,
            }

            resp_evil = await client.get(probe_url, headers=evil_headers)

            if _is_valid_ws_handshake(resp_evil, evil_key):
                # The server accepted the handshake despite an untrusted origin!
                # 3. Test Null Origin (Sandboxed iframe bypass)
                null_origin = "null"
                null_key = generate_websocket_key()
                null_headers = {
                    "Upgrade": "websocket",
                    "Connection": "Upgrade",
                    "Sec-WebSocket-Key": null_key,
                    "Sec-WebSocket-Version": "13",
                    "Origin": null_origin,
                }
                resp_null = await client.get(probe_url, headers=null_headers)
                null_bypassed = _is_valid_ws_handshake(resp_null, null_key)

                evidence_lines = [
                    f"Target Endpoint: {probe_url}",
                    f"Untrusted Origin: '{evil_origin}' -> Status {resp_evil.status_code} (101 Switching Protocols)",
                    f"Sec-WebSocket-Accept: {resp_evil.headers.get('sec-websocket-accept', 'Present')}",
                ]
                if null_bypassed:
                    evidence_lines.append(f"Null Origin: 'null' -> Status {resp_null.status_code} (Sandboxed iframe bypass confirmed)")

                findings.append(
                    WebFinding(
                        title="Cross-Site WebSocket Hijacking (CSWSH) - Origin Validation Bypass",
                        severity=RiskSeverity.HIGH,
                        category="WebSockets",
                        cwe_id="CWE-1385",
                        owasp_tag="A01:2021-Broken Access Control",
                        description=(
                            f"The WebSocket handshake at '{probe_url}' does not validate the HTTP 'Origin' header. "
                            "An attacker can host a malicious webpage that establishes a WebSocket connection to this "
                            "endpoint using the victim's ambient browser cookies or session context. This permits the attacker "
                            "to read sensitive bi-directional messages, exfiltrate data, or dispatch unauthorized commands."
                        ),
                        endpoint=probe_url,
                        evidence="\n".join(evidence_lines),
                        remediation=(
                            "1. Validate the 'Origin' header against a strict whitelist of trusted application domains during the WebSocket handshake.\n"
                            "2. Implement anti-CSRF challenge tokens or ephemeral cryptographically signed tickets in the WebSocket handshake query/headers.\n"
                            "3. Enforce SameSite=Strict cookies to prevent ambient session transmission on cross-origin WebSocket requests."
                        ),
                    )
                )

            # 4. Test Deprecated / Invalid Protocol Version
            ver_key = generate_websocket_key()
            ver_headers = {
                "Upgrade": "websocket",
                "Connection": "Upgrade",
                "Sec-WebSocket-Key": ver_key,
                "Sec-WebSocket-Version": "8",  # Deprecated old draft version
                "Origin": legit_origin,
            }
            resp_ver = await client.get(probe_url, headers=ver_headers)
            # A strict RFC 6455 server should return 400 or 426 with Sec-WebSocket-Version: 13
            if resp_ver.status_code == 101:
                findings.append(
                    WebFinding(
                        title="WebSocket Protocol Version Downgrade Permitted",
                        severity=RiskSeverity.LOW,
                        category="WebSockets",
                        cwe_id="CWE-757",
                        owasp_tag="A05:2021-Security Misconfiguration",
                        description=(
                            f"The WebSocket service at '{probe_url}' accepted an obsolete protocol version (Sec-WebSocket-Version: 8). "
                            "RFC 6455 requires servers to reject unsupported versions with HTTP 426 (Upgrade Required) and specify 'Sec-WebSocket-Version: 13'."
                        ),
                        endpoint=probe_url,
                        evidence=f"Sec-WebSocket-Version: 8 accepted with HTTP {resp_ver.status_code}",
                        remediation="Configure the WebSocket server to mandate RFC 6455 (Sec-WebSocket-Version: 13) and return HTTP 426 for older versions.",
                    )
                )

        except (httpx.RequestError, httpx.TimeoutException) as exc:
            logger.debug("WebSocket probe to '%s' failed: %s", probe_url, exc)
            continue
        except Exception as exc:
            logger.debug("Unexpected error during WebSocket audit of '%s': %s", probe_url, exc)
            continue

    return findings
