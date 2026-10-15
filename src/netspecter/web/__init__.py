"""
NetSpecter Web Security & OWASP Audit Package.
"""

from netspecter.web.client import get_async_http_client
from netspecter.web.cmdi_audit import audit_cmdi
from netspecter.web.cookies import audit_cookies
from netspecter.web.cors import audit_cors
from netspecter.web.disclosure import audit_information_disclosure
from netspecter.web.engine import audit_web_target, detect_tech_stack
from netspecter.web.headers import audit_security_headers
from netspecter.web.sqli_audit import audit_sqli
from netspecter.web.ssl_audit import audit_tls_certificate
from netspecter.web.ssrf_audit import audit_ssrf
from netspecter.web.traversal_audit import audit_path_traversal
from netspecter.web.xss_audit import audit_xss
from netspecter.web.xxe_audit import audit_xxe

__all__ = [
    "audit_cmdi",
    "audit_cookies",
    "audit_cors",
    "audit_information_disclosure",
    "audit_path_traversal",
    "audit_security_headers",
    "audit_sqli",
    "audit_ssrf",
    "audit_tls_certificate",
    "audit_web_target",
    "audit_xxe",
    "audit_xss",
    "detect_tech_stack",
    "get_async_http_client",
]
