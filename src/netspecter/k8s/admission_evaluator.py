"""
NetSpecter Kubernetes Admission Controller & Policy Engine Auditor.
Audits MutatingWebhookConfiguration, ValidatingWebhookConfiguration, and verifies
cluster policy enforcement via OPA Gatekeeper ConstraintTemplates and Kyverno ClusterPolicies.
"""

from __future__ import annotations

import logging
from typing import Any

from netspecter.core.models import RiskSeverity, WebFinding
from netspecter.k8s.models import AdmissionWebhookRisk

logger = logging.getLogger("netspecter.k8s.admission_evaluator")

SYSTEM_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease"}


class AdmissionControllerAuditor:
    """
    Audits Kubernetes dynamic admission controllers and policy enforcement engines.
    """

    def __init__(self) -> None:
        self.webhook_risks: list[AdmissionWebhookRisk] = []
        self.policy_templates: list[str] = []

    def load_manifests(self, manifest_items: list[dict[str, Any]]) -> None:
        """Parse manifest items for admission webhooks and policy engine templates."""
        for item in manifest_items:
            kind = item.get("kind", "")
            metadata = item.get("metadata", {})
            name = metadata.get("name", "unnamed")

            if kind in ("MutatingWebhookConfiguration", "ValidatingWebhookConfiguration"):
                webhooks = item.get("webhooks", [])
                for wh in webhooks:
                    self._audit_webhook(name, kind, wh)

            elif kind in ("ConstraintTemplate", "ClusterPolicy", "Policy"):
                self.policy_templates.append(f"{kind}/{name}")

    def _audit_webhook(self, config_name: str, config_kind: str, wh: dict[str, Any]) -> None:
        wh_name = wh.get("name", config_name)
        failure_policy = wh.get("failurePolicy", "Fail")
        timeout_seconds = wh.get("timeoutSeconds", 10)
        client_config = wh.get("clientConfig", {})
        service = client_config.get("service", {})
        svc_ns = service.get("namespace", "default")
        svc_name = service.get("name", "webhook-service")
        raw_url = client_config.get("url", "")
        ca_bundle = client_config.get("caBundle")

        namespace_selector = wh.get("namespaceSelector", {})
        match_expressions = namespace_selector.get("matchExpressions", [])

        # Check if webhook has excessive timeout causing API server latency
        if timeout_seconds > 15:
            self.webhook_risks.append(
                AdmissionWebhookRisk(
                    name=wh_name,
                    webhook_type=config_kind,
                    service_namespace=svc_ns,
                    service_name=svc_name,
                    failure_policy=failure_policy,
                    intercepts_system_namespaces=False,
                    missing_ca_bundle=False,
                    severity=RiskSeverity.LOW,
                    description=f"Webhook '{wh_name}' defines excessive timeout of {timeout_seconds}s. This can degrade API server responsiveness.",
                    remediation="Reduce 'timeoutSeconds' to 10 or fewer seconds.",
                )
            )

        # Check if kube-system is excluded
        intercepts_system = True
        for expr in match_expressions:
            if (
                expr.get("key") in ("kubernetes.io/metadata.name", "name")
                and expr.get("operator") == "NotIn"
            ):
                vals = set(expr.get("values", []))
                if SYSTEM_NAMESPACES.issubset(vals):
                    intercepts_system = False
                    break

        # 1. Insecure Failure Policy: Ignore
        if failure_policy.lower() == "ignore":
            self.webhook_risks.append(
                AdmissionWebhookRisk(
                    name=wh_name,
                    webhook_type=config_kind,
                    service_namespace=svc_ns,
                    service_name=svc_name,
                    failure_policy=failure_policy,
                    intercepts_system_namespaces=intercepts_system,
                    missing_ca_bundle=(ca_bundle is None or len(ca_bundle) == 0) and not raw_url,
                    severity=RiskSeverity.HIGH,
                    description=(
                        f"Admission webhook '{wh_name}' sets 'failurePolicy: Ignore'. "
                        "If the webhook endpoint fails, times out, or is DoS attacked, "
                        "Kubernetes silently permits all unauthorized or vulnerable resources."
                    ),
                    remediation="Change 'failurePolicy: Fail' to guarantee security enforcement.",
                )
            )

        # 2. Intercepting System Namespaces
        if intercepts_system:
            self.webhook_risks.append(
                AdmissionWebhookRisk(
                    name=wh_name,
                    webhook_type=config_kind,
                    service_namespace=svc_ns,
                    service_name=svc_name,
                    failure_policy=failure_policy,
                    intercepts_system_namespaces=True,
                    missing_ca_bundle=False,
                    severity=RiskSeverity.MEDIUM,
                    description=(
                        f"Webhook '{wh_name}' intercepts core system namespaces (kube-system). "
                        "A webhook malfunction or deadlock can prevent critical system pods (DNS, CNI) from scheduling."
                    ),
                    remediation=(
                        "Add a 'namespaceSelector' with matchExpressions excluding 'kube-system' and 'kube-node-lease'."
                    ),
                )
            )

        # 3. Plaintext HTTP URL
        if raw_url and raw_url.startswith("http://"):
            self.webhook_risks.append(
                AdmissionWebhookRisk(
                    name=wh_name,
                    webhook_type=config_kind,
                    service_namespace=svc_ns,
                    service_name=svc_name,
                    failure_policy=failure_policy,
                    intercepts_system_namespaces=intercepts_system,
                    missing_ca_bundle=True,
                    severity=RiskSeverity.CRITICAL,
                    description=(
                        f"Webhook '{wh_name}' uses unencrypted HTTP url '{raw_url}'. "
                        "Admission review payloads contain sensitive manifest data and can be tampered in transit."
                    ),
                    remediation="Configure HTTPS endpoint with TLS certificate and valid caBundle.",
                )
            )

    def convert_to_web_findings(self) -> list[WebFinding]:
        """Convert discovered admission risks to NetSpecter WebFinding objects."""
        findings: list[WebFinding] = []
        for r in self.webhook_risks:
            findings.append(
                WebFinding(
                    title=f"K8s Admission Webhook Risk ({r.name})",
                    severity=r.severity,
                    category="Kubernetes-Admission",
                    description=r.description,
                    endpoint=f"{r.webhook_type}/{r.name}",
                    evidence=f"failurePolicy={r.failure_policy}, intercepts_system={r.intercepts_system_namespaces}",
                    remediation=r.remediation,
                    cwe_id="CWE-284",
                )
            )
        return findings
