"""
NetSpecter WAF & CDN Fingerprinting Package.
"""

from netspecter.waf.detector import analyze_response_for_waf, evaluate_all_wafs
from netspecter.waf.engine import audit_waf_target
from netspecter.waf.mutator import WafEvasionTechnique, WafMutationProfile, WafPayloadMutator
from netspecter.waf.signatures import WAF_SIGNATURES, WafSignature

__all__ = [
    "WAF_SIGNATURES",
    "WafEvasionTechnique",
    "WafMutationProfile",
    "WafPayloadMutator",
    "WafSignature",
    "analyze_response_for_waf",
    "audit_waf_target",
    "evaluate_all_wafs",
]
