"""
NetSpecter Web Security & OWASP Audit Package.
"""

from netspecter.web.backup_hunter import audit_backup_artifacts
from netspecter.web.cache_audit import audit_cache_poisoning
from netspecter.web.client import get_async_http_client
from netspecter.web.cmdi_audit import audit_cmdi
from netspecter.web.cookies import audit_cookies
from netspecter.web.cors import audit_cors
from netspecter.web.disclosure import audit_information_disclosure
from netspecter.web.engine import audit_web_target, detect_tech_stack
from netspecter.web.headers import audit_security_headers
from netspecter.web.idor_audit import audit_idor
from netspecter.web.mass_assignment_audit import audit_mass_assignment
from netspecter.web.nosqli_audit import audit_nosqli
from netspecter.web.oauth_audit import audit_oauth_endpoint, audit_oidc_discovery
from netspecter.web.race_audit import audit_race_condition
from netspecter.web.redirect_audit import audit_open_redirect
from netspecter.web.smuggling_audit import audit_request_smuggling
from netspecter.web.sqli_audit import audit_sqli
from netspecter.web.ssl_audit import audit_tls_certificate
from netspecter.web.ssrf_audit import audit_ssrf
from netspecter.web.traversal_audit import audit_path_traversal
from netspecter.web.websocket_audit import audit_websocket_endpoint
from netspecter.web.xss_audit import audit_xss
from netspecter.web.xxe_audit import audit_xxe

__all__ = [
    "audit_backup_artifacts",
    "audit_cache_poisoning",
    "audit_cmdi",
    "audit_cookies",
    "audit_cors",
    "audit_idor",
    "audit_information_disclosure",
    "audit_mass_assignment",
    "audit_nosqli",
    "audit_oauth_endpoint",
    "audit_oidc_discovery",
    "audit_open_redirect",
    "audit_path_traversal",
    "audit_race_condition",
    "audit_request_smuggling",
    "audit_security_headers",
    "audit_sqli",
    "audit_ssrf",
    "audit_tls_certificate",
    "audit_web_target",
    "audit_websocket_endpoint",
    "audit_xss",
    "audit_xxe",
    "detect_tech_stack",
    "get_async_http_client",
]
