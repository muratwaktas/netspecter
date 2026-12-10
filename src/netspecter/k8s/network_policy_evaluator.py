"""
NetSpecter Kubernetes NetworkPolicy Multi-Tenant Isolation & Microsegmentation Simulator.
Analyzes NetworkPolicy rules across namespaces, computes traffic isolation matrices,
flags unprotected pods, and identifies cloud metadata (169.254.169.254) exfiltration risks.
"""

from __future__ import annotations

import logging
from typing import Any

from netspecter.k8s.models import (
    K8sNetworkPolicy,
    K8sNetworkPolicyPeer,
    K8sNetworkPolicyPort,
    K8sNetworkPolicyRule,
    K8sPodWorkload,
    NetworkPolicyAuditResult,
)

logger = logging.getLogger("netspecter.k8s.network_policy_evaluator")

METADATA_IP = "169.254.169.254"


class NetworkPolicyEvaluator:
    """
    Evaluates multi-tenant microsegmentation and NetworkPolicy coverage in Kubernetes.
    """

    def __init__(self) -> None:
        self.network_policies: list[K8sNetworkPolicy] = []
        self.workloads: list[K8sPodWorkload] = []

    def load_manifests(self, manifest_items: list[dict[str, Any]]) -> None:
        """Parse raw manifest items for NetworkPolicy and Workloads."""
        for item in manifest_items:
            kind = item.get("kind", "")
            metadata = item.get("metadata", {})
            name = metadata.get("name", "unnamed")
            namespace = metadata.get("namespace", "default")

            if kind == "NetworkPolicy":
                spec = item.get("spec", {})
                pod_selector = spec.get("podSelector", {}).get("matchLabels", {})
                policy_types = spec.get("policyTypes", ["Ingress"])

                ingress_rules: list[K8sNetworkPolicyRule] = []
                for ing in spec.get("ingress", []):
                    ingress_rules.append(self._parse_rule(ing, is_ingress=True))

                egress_rules: list[K8sNetworkPolicyRule] = []
                for eg in spec.get("egress", []):
                    egress_rules.append(self._parse_rule(eg, is_ingress=False))

                self.network_policies.append(
                    K8sNetworkPolicy(
                        name=name,
                        namespace=namespace,
                        pod_selector=pod_selector,
                        policy_types=policy_types,
                        ingress_rules=ingress_rules,
                        egress_rules=egress_rules,
                    )
                )

    def register_workloads(self, workloads: list[K8sPodWorkload]) -> None:
        """Register inspected workloads to compute pod-level policy coverage."""
        self.workloads.extend(workloads)

    @staticmethod
    def _parse_rule(rule_dict: dict[str, Any], is_ingress: bool) -> K8sNetworkPolicyRule:
        ports: list[K8sNetworkPolicyPort] = []
        for p in rule_dict.get("ports", []):
            ports.append(
                K8sNetworkPolicyPort(
                    protocol=p.get("protocol", "TCP"),
                    port=p.get("port"),
                    end_port=p.get("endPort"),
                )
            )

        peers: list[K8sNetworkPolicyPeer] = []
        peer_key = "from" if is_ingress else "to"
        for peer in rule_dict.get(peer_key, []):
            pod_sel = peer.get("podSelector", {})
            ns_sel = peer.get("namespaceSelector", {})
            ip_block = peer.get("ipBlock", {})

            peers.append(
                K8sNetworkPolicyPeer(
                    pod_selector=pod_sel.get("matchLabels") if pod_sel is not None else None,
                    namespace_selector=ns_sel.get("matchLabels") if ns_sel is not None else None,
                    ip_block_cidr=ip_block.get("cidr") if ip_block else None,
                    ip_block_except=ip_block.get("except", []) if ip_block else [],
                )
            )

        return K8sNetworkPolicyRule(
            ports=ports,
            from_peers=peers if is_ingress else [],
            to_peers=peers if not is_ingress else [],
        )

    def _matches_pod_selector(self, workload: K8sPodWorkload, selector: dict[str, str]) -> bool:
        """Check if a workload's labels match a NetworkPolicy podSelector."""
        if not selector:
            # Empty selector matches ALL pods in the namespace
            return True
        for k, v in selector.items():
            if workload.labels.get(k) != v:
                return False
        return True

    def audit_namespaces(self) -> list[NetworkPolicyAuditResult]:
        """
        Evaluate isolation for each active namespace containing workloads or policies.
        """
        all_namespaces = {w.namespace for w in self.workloads} | {
            p.namespace for p in self.network_policies
        }
        if not all_namespaces:
            all_namespaces = {"default"}

        results: list[NetworkPolicyAuditResult] = []

        for ns in sorted(all_namespaces):
            ns_policies = [p for p in self.network_policies if p.namespace == ns]
            ns_workloads = [w for w in self.workloads if w.namespace == ns]

            # 1. Check Default Deny Ingress & Egress
            has_default_deny_ingress = False
            has_default_deny_egress = False

            for p in ns_policies:
                # Default deny has empty podSelector ({}) and empty rules list
                if not p.pod_selector:
                    if "Ingress" in p.policy_types and not p.ingress_rules:
                        has_default_deny_ingress = True
                    if "Egress" in p.policy_types and not p.egress_rules:
                        has_default_deny_egress = True

            # 2. Evaluate Protected vs Unprotected Pods
            protected_count = 0
            unprotected_pod_names: list[str] = []

            for w in ns_workloads:
                # A pod is considered protected if at least one NetworkPolicy matches its labels
                matching_policies = [
                    p for p in ns_policies if self._matches_pod_selector(w, p.pod_selector)
                ]
                if matching_policies:
                    protected_count += 1
                else:
                    unprotected_pod_names.append(f"{w.kind}/{w.name}")

            # 3. Check Cloud Metadata Protection (169.254.169.254)
            # Metadata is blocked if either default deny egress exists OR an explicit ipBlock denies 169.254.169.254/32
            metadata_blocked = False
            if has_default_deny_egress:
                metadata_blocked = True
            else:
                for p in ns_policies:
                    if "Egress" in p.policy_types:
                        for eg_rule in p.egress_rules:
                            for peer in eg_rule.to_peers:
                                if (
                                    peer.ip_block_cidr == "0.0.0.0/0"
                                    and METADATA_IP in peer.ip_block_except
                                ):
                                    metadata_blocked = True
                                    break

            # 4. Compute Isolation Score (0 to 100)
            score = 0.0
            if has_default_deny_ingress:
                score += 35.0
            if has_default_deny_egress:
                score += 35.0
            if metadata_blocked and not has_default_deny_egress:
                score += 15.0

            total_pods = len(ns_workloads)
            if total_pods > 0:
                coverage_ratio = protected_count / total_pods
                score += coverage_ratio * 30.0
            else:
                score = min(score + 30.0, 100.0)

            score = min(score, 100.0)

            results.append(
                NetworkPolicyAuditResult(
                    namespace=ns,
                    has_default_deny_ingress=has_default_deny_ingress,
                    has_default_deny_egress=has_default_deny_egress,
                    total_pods=total_pods,
                    protected_pods=protected_count,
                    unprotected_pods=unprotected_pod_names,
                    cloud_metadata_accessible=not metadata_blocked,
                    cross_namespace_leakage_risk=not (
                        has_default_deny_ingress and has_default_deny_egress
                    ),
                    isolation_score=round(score, 1),
                )
            )

        return results

    def generate_remediation_policy(self, namespace: str) -> str:
        """
        Synthesize a hardened zero-trust NetworkPolicy YAML manifest
        enforcing default-deny and explicitly blocking cloud metadata exfiltration.
        """
        return f"""# NetSpecter Zero-Trust NetworkPolicy for Namespace: {namespace}
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: netspecter-default-deny-all
  namespace: {namespace}
  labels:
    app.kubernetes.io/managed-by: netspecter-kubespecter
spec:
  podSelector: {{}}
  policyTypes:
  - Ingress
  - Egress
---
# NetSpecter Metadata Defense: Allow Egress except Cloud IMDS (169.254.169.254)
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: netspecter-block-cloud-metadata
  namespace: {namespace}
  labels:
    app.kubernetes.io/managed-by: netspecter-kubespecter
spec:
  podSelector: {{}}
  policyTypes:
  - Egress
  egress:
  # Allow all internet/cluster egress EXCEPT cloud metadata endpoint
  - to:
    - ipBlock:
        cidr: 0.0.0.0/0
        except:
        - 169.254.169.254/32
  # Allow internal DNS queries
  - ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
"""
