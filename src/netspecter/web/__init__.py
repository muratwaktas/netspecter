"""
NetSpecter Web Security & OWASP Audit Package.
"""

from netspecter.web.client import get_async_http_client
from netspecter.web.cookies import audit_cookies
from netspecter.web.cors import audit_cors
from netspecter.web.disclosure import audit_information_disclosure
from netspecter.web.engine import audit_web_target, detect_tech_stack
from netspecter.web.headers import audit_security_headers
from netspecter.web.ssl_audit import audit_tls_certificate

__all__ = [
    "audit_cookies",
    "audit_cors",
    "audit_information_disclosure",
    "audit_security_headers",
    "audit_tls_certificate",
    "audit_web_target",
    "detect_tech_stack",
    "get_async_http_client",
]
