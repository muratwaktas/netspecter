"""
NetSpecter HTTP/HTTPS MITM Proxy & Interceptor Package.
Exports the core ProxyEngine, MitmProxyServer, CertificateAuthority,
TamperEngine, and associated models.
"""

from netspecter.proxy.ca import CertificateAuthority
from netspecter.proxy.engine import ProxyEngine
from netspecter.proxy.models import (
    InterceptDecision,
    ProxyFlow,
    ProxyHttpMethod,
    ProxyRequest,
    ProxyResponse,
    ProxySessionStats,
    TamperAction,
    TamperPhase,
    TamperRule,
)
from netspecter.proxy.server import MitmProxyServer
from netspecter.proxy.tamper import TamperEngine

__all__ = [
    "CertificateAuthority",
    "InterceptDecision",
    "MitmProxyServer",
    "ProxyEngine",
    "ProxyFlow",
    "ProxyHttpMethod",
    "ProxyRequest",
    "ProxyResponse",
    "ProxySessionStats",
    "TamperAction",
    "TamperEngine",
    "TamperPhase",
    "TamperRule",
]
