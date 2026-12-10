"""
NetSpecter Zero Trust Policy Auditor & Artifact Generator.
Audits service mesh (Istio, Linkerd, Consul) and Kubernetes microsegmentation policies,
detects permissive mTLS and missing default-deny Layer 7 controls, and compiles turnkey hardened ZTNA manifests.
"""

from __future__ import annotations

import logging

from netspecter.zerotrust.models import ServiceMeshPolicyAudit

logger = logging.getLogger(__name__)


class ZeroTrustPolicyAuditor:
    """Audits service mesh policies and generates turnkey Zero Trust configuration manifests."""

    @classmethod
    def audit_service_mesh(
        cls,
        raw_manifests: str | None = None,
        mesh_flavor: str = "Istio",
    ) -> ServiceMeshPolicyAudit:
        """
        Audits service mesh YAML manifests or inspects default mesh security posture.
        """
        manifest_text = raw_manifests or ""
        flaws: list[dict[str, str]] = []

        mtls_mode = "PERMISSIVE"
        has_default_deny = False
        has_spiffe = False

        if "mode: STRICT" in manifest_text or "STRICT" in manifest_text:
            mtls_mode = "STRICT"
            has_spiffe = True
        elif "mode: DISABLE" in manifest_text or "DISABLE" in manifest_text:
            mtls_mode = "DISABLED"
            flaws.append(
                {
                    "severity": "CRITICAL",
                    "flaw": "Service mesh mTLS is explicitly DISABLED.",
                    "remediation": "Configure PeerAuthentication with 'mode: STRICT' cluster-wide.",
                }
            )
        else:
            # Default or Permissive
            mtls_mode = "PERMISSIVE"
            flaws.append(
                {
                    "severity": "HIGH",
                    "flaw": "Service mesh mTLS is in PERMISSIVE mode (unauthenticated plaintext fallback permitted).",
                    "remediation": "Update PeerAuthentication to 'mode: STRICT' across all production namespaces.",
                }
            )

        if "AuthorizationPolicy" in manifest_text:
            if (
                "action: DENY" in manifest_text
                or "{}" in manifest_text
                or "action: ALLOW\n  rules: []" in manifest_text
            ):
                has_default_deny = True
            else:
                flaws.append(
                    {
                        "severity": "HIGH",
                        "flaw": "AuthorizationPolicy present but lacks explicit default-deny baseline rule.",
                        "remediation": "Apply an empty default-deny AuthorizationPolicy before adding granular allow rules.",
                    }
                )
        else:
            flaws.append(
                {
                    "severity": "HIGH",
                    "flaw": "No Layer 7 AuthorizationPolicy detected; microservices rely on perimeter ingress trust.",
                    "remediation": "Deploy Layer 7 AuthorizationPolicies enforcing service-to-service RBAC.",
                }
            )

        # Generate turnkey hardened snippet
        hardened_yaml = cls.generate_istio_hardened_bundle(namespace="production")

        return ServiceMeshPolicyAudit(
            target_mesh=mesh_flavor,
            mtls_mode=mtls_mode,
            has_default_deny_auth=has_default_deny,
            spiffe_identity_validated=has_spiffe,
            total_policies_audited=max(1, len(manifest_text.split("---")) if manifest_text else 1),
            flaws_detected=flaws,
            hardened_policy_snippet=hardened_yaml,
        )

    @classmethod
    def generate_istio_strict_mtls_yaml(cls, namespace: str = "production") -> str:
        """Generates drop-in PeerAuthentication enforcing strict mTLS."""
        return (
            "apiVersion: security.istio.io/v1beta1\n"
            "kind: PeerAuthentication\n"
            "metadata:\n"
            "  name: default-strict-mtls\n"
            f"  namespace: {namespace}\n"
            "spec:\n"
            "  mtls:\n"
            "    mode: STRICT\n"
        )

    @classmethod
    def generate_istio_default_deny_auth_yaml(cls, namespace: str = "production") -> str:
        """Generates drop-in AuthorizationPolicy enforcing default-deny zero trust."""
        return (
            "apiVersion: security.istio.io/v1beta1\n"
            "kind: AuthorizationPolicy\n"
            "metadata:\n"
            "  name: global-default-deny\n"
            f"  namespace: {namespace}\n"
            "spec:\n"
            "  {}\n"
        )

    @classmethod
    def generate_k8s_zero_trust_networkpolicy_yaml(
        cls,
        service_name: str = "payment-database",
        allowed_app: str = "payment-service",
        namespace: str = "production",
        port: int = 5432,
    ) -> str:
        """Generates hardened Kubernetes NetworkPolicy isolating crown-jewel databases."""
        return (
            "apiVersion: networking.k8s.io/v1\n"
            "kind: NetworkPolicy\n"
            "metadata:\n"
            f"  name: isolate-{service_name}\n"
            f"  namespace: {namespace}\n"
            "spec:\n"
            "  podSelector:\n"
            "    matchLabels:\n"
            f"      app: {service_name}\n"
            "  policyTypes:\n"
            "  - Ingress\n"
            "  - Egress\n"
            "  ingress:\n"
            "  - from:\n"
            "    - podSelector:\n"
            "        matchLabels:\n"
            f"          app: {allowed_app}\n"
            "    ports:\n"
            f"    - port: {port}\n"
            "      protocol: TCP\n"
            "  egress: [] # Block all unsolicited database outbound egress\n"
        )

    @classmethod
    def generate_istio_hardened_bundle(cls, namespace: str = "production") -> str:
        """Generates complete multi-resource Zero Trust bundle."""
        parts = [
            "# --- 1. Enforce STRICT mTLS (NIST SP 800-207 Tenet 2) ---",
            cls.generate_istio_strict_mtls_yaml(namespace=namespace).strip(),
            "---",
            "# --- 2. Enforce Default-Deny Layer 7 Authorization (NIST SP 800-207 Tenet 6) ---",
            cls.generate_istio_default_deny_auth_yaml(namespace=namespace).strip(),
            "---",
            "# --- 3. Crown Jewel Workload Isolation NetworkPolicy ---",
            cls.generate_k8s_zero_trust_networkpolicy_yaml(
                service_name="payment-vault",
                allowed_app="auth-service",
                namespace=namespace,
                port=5432,
            ).strip(),
        ]
        return "\n".join(parts)
