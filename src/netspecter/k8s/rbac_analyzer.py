"""
NetSpecter Kubernetes RBAC Privilege Escalation & Attack Graph Engine.
Performs in-depth analysis of Roles, ClusterRoles, RoleBindings, ClusterRoleBindings,
identifies privilege escalation vectors to cluster-admin, and builds interactive attack paths.
"""

from __future__ import annotations

import logging
from typing import Any

from netspecter.core.models import RiskSeverity
from netspecter.k8s.models import (
    K8sPolicyRule,
    K8sRole,
    K8sRoleBinding,
    K8sSubject,
    RBACEscalationPath,
    RBACEscalationVector,
    RBACVerb,
)

logger = logging.getLogger("netspecter.k8s.rbac_analyzer")


class RBACAttackGraphEngine:
    """
    Graph-based analyzer for Kubernetes Role-Based Access Control (RBAC).
    Discovers privilege escalation vectors from unprivileged ServiceAccounts/Users to cluster-admin.
    """

    def __init__(self) -> None:
        self.roles: dict[str, K8sRole] = {}  # key: "namespace/name" or "name"
        self.role_bindings: list[K8sRoleBinding] = []
        self.subjects: set[K8sSubject] = set()

    def add_role(self, role: K8sRole) -> None:
        """Register a Role or ClusterRole in the analyzer."""
        key = role.name if role.is_cluster_role else f"{role.namespace}/{role.name}"
        self.roles[key] = role

    def add_role_binding(self, binding: K8sRoleBinding) -> None:
        """Register a RoleBinding or ClusterRoleBinding."""
        self.role_bindings.append(binding)
        for sub in binding.subjects:
            self.subjects.add(sub)

    def load_manifests(self, manifest_items: list[dict[str, Any]]) -> None:
        """Parse raw Kubernetes manifest dictionaries into RBAC structures."""
        for item in manifest_items:
            kind = item.get("kind", "")
            metadata = item.get("metadata", {})
            name = metadata.get("name", "")
            namespace = metadata.get("namespace", "default")

            if kind in ("Role", "ClusterRole"):
                is_cluster = kind == "ClusterRole"
                rules_raw = item.get("rules", [])
                rules: list[K8sPolicyRule] = []
                for r in rules_raw:
                    rules.append(
                        K8sPolicyRule(
                            verbs=[v.lower() for v in r.get("verbs", [])],
                            api_groups=[g.lower() for g in r.get("apiGroups", [])],
                            resources=[res.lower() for res in r.get("resources", [])],
                            resource_names=r.get("resourceNames", []),
                            non_resource_urls=r.get("nonResourceURLs", []),
                        )
                    )
                self.add_role(
                    K8sRole(
                        name=name,
                        namespace="" if is_cluster else namespace,
                        is_cluster_role=is_cluster,
                        rules=rules,
                        labels=metadata.get("labels", {}),
                        annotations=metadata.get("annotations", {}),
                    )
                )

            elif kind in ("RoleBinding", "ClusterRoleBinding"):
                is_cluster = kind == "ClusterRoleBinding"
                role_ref = item.get("roleRef", {})
                role_name = role_ref.get("name", "")
                role_kind = role_ref.get("kind", "ClusterRole")

                subjects_raw = item.get("subjects", [])
                subjects: list[K8sSubject] = []
                for s in subjects_raw:
                    subjects.append(
                        K8sSubject(
                            kind=s.get("kind", "ServiceAccount"),
                            name=s.get("name", ""),
                            namespace=s.get("namespace", namespace),
                            api_group=s.get("apiGroup", ""),
                        )
                    )

                self.add_role_binding(
                    K8sRoleBinding(
                        name=name,
                        namespace="" if is_cluster else namespace,
                        is_cluster_binding=is_cluster,
                        role_kind=role_kind,
                        role_name=role_name,
                        subjects=subjects,
                    )
                )

    def _get_effective_rules(self, subject: K8sSubject) -> list[tuple[K8sRoleBinding, K8sRole]]:
        """Find all roles bound to a given subject."""
        bound_roles: list[tuple[K8sRoleBinding, K8sRole]] = []
        for b in self.role_bindings:
            matched = any(
                s.name == subject.name
                and s.kind == subject.kind
                and (subject.kind != "ServiceAccount" or s.namespace == subject.namespace)
                for s in b.subjects
            )
            if matched:
                role_key = (
                    b.role_name if b.role_kind == "ClusterRole" else f"{b.namespace}/{b.role_name}"
                )
                role = self.roles.get(role_key)
                if not role and b.role_kind == "ClusterRole":
                    role = self.roles.get(b.role_name)
                if role:
                    bound_roles.append((b, role))
        return bound_roles

    @staticmethod
    def _has_permission(
        rule: K8sPolicyRule,
        target_verbs: list[str],
        target_resources: list[str],
        target_api_group: str = "",
    ) -> bool:
        """Check if rule grants verbs on resources within api_group."""
        verb_match = "*" in rule.verbs or any(v in rule.verbs for v in target_verbs)
        if not verb_match:
            return False

        res_match = "*" in rule.resources or any(r in rule.resources for r in target_resources)
        if not res_match:
            return False

        if target_api_group:
            group_match = (
                "*" in rule.api_groups
                or "" in rule.api_groups
                or target_api_group in rule.api_groups
            )
            return group_match
        return True

    def analyze_privilege_escalation(self) -> list[RBACEscalationPath]:
        """
        Identify all privilege escalation attack paths in the registered RBAC state.
        """
        paths: list[RBACEscalationPath] = []

        for subject in self.subjects:
            bindings_and_roles = self._get_effective_rules(subject)

            for binding, role in bindings_and_roles:
                for rule in role.rules:
                    # 1. Wildcard Cluster-Admin
                    if ("*" in rule.verbs or "all" in rule.verbs) and (
                        "*" in rule.resources or "all" in rule.resources
                    ):
                        if binding.is_cluster_binding or role.is_cluster_role:
                            paths.append(
                                RBACEscalationPath(
                                    source_subject=subject,
                                    target_role="cluster-admin",
                                    escalation_vector=RBACEscalationVector.WILDCARD_ADMIN,
                                    severity=RiskSeverity.CRITICAL,
                                    hops=[
                                        f"Subject: {subject.kind}/{subject.name}",
                                        f"Binding: {binding.name}",
                                        f"Role: {role.name}",
                                        "Target: Full Cluster Compromise",
                                    ],
                                    description=(
                                        f"Subject '{subject.name}' has wildcard '*' permissions across "
                                        f"all resources via ClusterRole '{role.name}'."
                                    ),
                                    exploit_steps=[
                                        "Direct execution of any Kubernetes API request.",
                                        "Ability to read all Secrets, execute into any container, or drain nodes.",
                                    ],
                                    remediation_guidance=(
                                        "Restrict wildcard permissions. Apply least-privilege principles and "
                                        "split administrative functions into domain-scoped roles."
                                    ),
                                )
                            )

                    # 2. Bind or Escalate permission
                    if self._has_permission(
                        rule,
                        [RBACVerb.BIND, RBACVerb.ESCALATE],
                        ["clusterroles", "roles"],
                        "rbac.authorization.k8s.io",
                    ):
                        paths.append(
                            RBACEscalationPath(
                                source_subject=subject,
                                target_role="cluster-admin",
                                escalation_vector=RBACEscalationVector.BIND_ESCALATE,
                                severity=RiskSeverity.CRITICAL,
                                hops=[
                                    f"Subject: {subject.kind}/{subject.name}",
                                    f"Permission: bind/escalate on roles in '{role.name}'",
                                    "Action: Bind self to 'cluster-admin'",
                                    "Target: cluster-admin",
                                ],
                                description=(
                                    f"Subject '{subject.name}' has 'bind' or 'escalate' verbs on RBAC roles. "
                                    "This completely bypasses Kubernetes RBAC escalation prevention checks."
                                ),
                                exploit_steps=[
                                    "Create a ClusterRoleBinding attaching 'cluster-admin' to self.",
                                    "kubectl create clusterrolebinding pwn --clusterrole=cluster-admin --serviceaccount=...",
                                ],
                                remediation_guidance=(
                                    "Revoke 'bind' and 'escalate' verbs on roles and clusterroles for non-superadmin accounts."
                                ),
                            )
                        )

                    # 3. Impersonate Users or Groups
                    if self._has_permission(
                        rule, [RBACVerb.IMPERSONATE], ["users", "groups", "serviceaccounts"]
                    ):
                        paths.append(
                            RBACEscalationPath(
                                source_subject=subject,
                                target_role="system:masters",
                                escalation_vector=RBACEscalationVector.IMPERSONATE_USER_OR_GROUP,
                                severity=RiskSeverity.CRITICAL,
                                hops=[
                                    f"Subject: {subject.kind}/{subject.name}",
                                    "Permission: impersonate users/groups",
                                    "Target: Impersonate user in 'system:masters'",
                                ],
                                description=(
                                    f"Subject '{subject.name}' can impersonate arbitrary users or groups, "
                                    "enabling full takeover by impersonating 'system:admin' or group 'system:masters'."
                                ),
                                exploit_steps=[
                                    "Execute API requests with header 'Impersonate-User: system:admin' or 'Impersonate-Group: system:masters'.",
                                    "kubectl get secrets -A --as=system:admin --as-group=system:masters",
                                ],
                                remediation_guidance="Limit impersonation permissions strictly to tested audit proxies.",
                            )
                        )

                    # 4. Secrets Reader (Credential Theft)
                    if self._has_permission(
                        rule, [RBACVerb.GET, RBACVerb.LIST, RBACVerb.WATCH], ["secrets"]
                    ):
                        scope = (
                            "Cluster-wide"
                            if (binding.is_cluster_binding or role.is_cluster_role)
                            else f"Namespace {binding.namespace}"
                        )
                        paths.append(
                            RBACEscalationPath(
                                source_subject=subject,
                                target_role="Privilege Escalation via Stored Secrets",
                                escalation_vector=RBACEscalationVector.SECRET_STEALER,
                                severity=RiskSeverity.HIGH,
                                hops=[
                                    f"Subject: {subject.kind}/{subject.name}",
                                    f"Permission: read secrets ({scope})",
                                    "Action: Dump ServiceAccount tokens & cloud credentials",
                                ],
                                description=(
                                    f"Subject '{subject.name}' has read access to Secrets ({scope}). "
                                    "Can harvest admin ServiceAccount JWTs, cloud provider keys, and database passwords."
                                ),
                                exploit_steps=[
                                    "Dump secrets in kube-system namespace.",
                                    "Extract bootstrap tokens or cluster-admin service account tokens.",
                                    "Re-authenticate as stolen service account.",
                                ],
                                remediation_guidance=(
                                    "Scope secret access by resourceNames. Do not grant list/get on secrets cluster-wide."
                                ),
                            )
                        )

                    # 5. Pod Exec / Attach Breakout
                    if self._has_permission(rule, [RBACVerb.CREATE], ["pods/exec", "pods/attach"]):
                        paths.append(
                            RBACEscalationPath(
                                source_subject=subject,
                                target_role="Pod Execution / Container Escape",
                                escalation_vector=RBACEscalationVector.POD_EXEC_BREAKOUT,
                                severity=RiskSeverity.HIGH,
                                hops=[
                                    f"Subject: {subject.kind}/{subject.name}",
                                    "Permission: pods/exec",
                                    "Action: Exec into highly privileged system pods",
                                ],
                                description=(
                                    f"Subject '{subject.name}' can execute arbitrary commands inside running pods. "
                                    "Allows hopping into privileged pods (e.g. CNI plugins, CSI drivers) to compromise host nodes."
                                ),
                                exploit_steps=[
                                    "Locate privileged pods (e.g. kube-proxy, calico-node).",
                                    "kubectl exec -it <privileged-pod> -n kube-system -- /bin/sh",
                                    "Extract host tokens or access host filesystem via /proc/1/root.",
                                ],
                                remediation_guidance="Restrict pods/exec verb. Use Ephemeral Containers or audited debug workflows.",
                            )
                        )

                    # 6. Workload Creator (Privileged Pod Injection)
                    if self._has_permission(
                        rule, [RBACVerb.CREATE], ["pods", "deployments", "daemonsets", "jobs"]
                    ):
                        paths.append(
                            RBACEscalationPath(
                                source_subject=subject,
                                target_role="Node Root Takeover",
                                escalation_vector=RBACEscalationVector.PRIVILEGED_POD_CREATION,
                                severity=RiskSeverity.HIGH,
                                hops=[
                                    f"Subject: {subject.kind}/{subject.name}",
                                    "Permission: create workloads",
                                    "Action: Deploy privileged pod with hostPath: /",
                                ],
                                description=(
                                    f"Subject '{subject.name}' can deploy new workloads. Without Pod Security Admission, "
                                    "an attacker can launch a privileged container mounting the host root filesystem."
                                ),
                                exploit_steps=[
                                    "Deploy pod with securityContext.privileged=true and volume hostPath.path=/.",
                                    "Chroot into host root: chroot /host /bin/bash.",
                                    "Access kubelet credentials or rewrite host shadow file.",
                                ],
                                remediation_guidance=(
                                    "Enforce Pod Security Standards (Restricted or Baseline) via namespace labels "
                                    "pod-security.kubernetes.io/enforce=restricted."
                                ),
                            )
                        )

                    # 7. Node Proxy Takeover
                    if self._has_permission(rule, [RBACVerb.GET, RBACVerb.CREATE], ["nodes/proxy"]):
                        paths.append(
                            RBACEscalationPath(
                                source_subject=subject,
                                target_role="Kubelet API Compromise",
                                escalation_vector=RBACEscalationVector.NODE_PROXY_TAKEOVER,
                                severity=RiskSeverity.CRITICAL,
                                hops=[
                                    f"Subject: {subject.kind}/{subject.name}",
                                    "Permission: nodes/proxy",
                                    "Action: Execute code directly via Kubelet API endpoint",
                                ],
                                description=(
                                    f"Subject '{subject.name}' has nodes/proxy permission, bypassing API server RBAC "
                                    "by issuing commands directly through the Kubelet proxy."
                                ),
                                exploit_steps=[
                                    "Call /api/v1/nodes/<node-name>/proxy/run/<pod>/<container> to execute commands.",
                                ],
                                remediation_guidance="Revoke nodes/proxy access from non-node controller components.",
                            )
                        )

                    # 8. Certificate Signing Request (CSR) Approver
                    if self._has_permission(
                        rule,
                        [RBACVerb.UPDATE, RBACVerb.PATCH],
                        ["certificatesigningrequests/approval"],
                        "certificates.k8s.io",
                    ):
                        paths.append(
                            RBACEscalationPath(
                                source_subject=subject,
                                target_role="Cluster Client Certificate Minting",
                                escalation_vector=RBACEscalationVector.CSR_APPROVER_MINTER,
                                severity=RiskSeverity.CRITICAL,
                                hops=[
                                    f"Subject: {subject.kind}/{subject.name}",
                                    "Permission: approve CSRs",
                                    "Action: Mint client certificate for 'system:masters'",
                                ],
                                description=(
                                    f"Subject '{subject.name}' can approve CSRs, allowing creation of a valid TLS client certificate "
                                    "with CN=admin and O=system:masters."
                                ),
                                exploit_steps=[
                                    "Generate local TLS private key and submit CSR requesting system:masters group.",
                                    "Approve CSR using granted approval permission.",
                                    "Retrieve signed cluster-admin x509 certificate.",
                                ],
                                remediation_guidance="Limit CSR approval strictly to automated internal cluster controllers.",
                            )
                        )

                    # 9. Mutating Webhook Interceptor
                    if self._has_permission(
                        rule,
                        [RBACVerb.CREATE, RBACVerb.UPDATE, RBACVerb.PATCH],
                        ["mutatingwebhookconfigurations"],
                        "admissionregistration.k8s.io",
                    ):
                        paths.append(
                            RBACEscalationPath(
                                source_subject=subject,
                                target_role="API Mutation / Backdoor Injection",
                                escalation_vector=RBACEscalationVector.WEBHOOK_MUTATOR_BACKDOOR,
                                severity=RiskSeverity.CRITICAL,
                                hops=[
                                    f"Subject: {subject.kind}/{subject.name}",
                                    "Permission: modify mutating webhook configurations",
                                    "Action: Inject sidecar or backdoored command into all pods",
                                ],
                                description=(
                                    f"Subject '{subject.name}' can register mutating webhooks. "
                                    "Can intercept every Pod creation in the cluster and inject malicious sidecars or env vars."
                                ),
                                exploit_steps=[
                                    "Deploy an attacker-controlled HTTPS endpoint.",
                                    "Register MutatingWebhookConfiguration intercepting Pod creates.",
                                    "Mutate incoming Pod specs to inject malicious volumes and credentials.",
                                ],
                                remediation_guidance="Restrict admissionregistration.k8s.io permissions to cluster administrators only.",
                            )
                        )

                    # 10. ServiceAccount Token Request
                    if self._has_permission(rule, [RBACVerb.CREATE], ["serviceaccounts/token"]):
                        paths.append(
                            RBACEscalationPath(
                                source_subject=subject,
                                target_role="Arbitrary Token Minting",
                                escalation_vector=RBACEscalationVector.TOKEN_REQUEST_CREATION,
                                severity=RiskSeverity.HIGH,
                                hops=[
                                    f"Subject: {subject.kind}/{subject.name}",
                                    "Permission: create serviceaccounts/token",
                                    "Action: Mint tokens for high-privilege ServiceAccounts",
                                ],
                                description=(
                                    f"Subject '{subject.name}' can request projected tokens for any ServiceAccount, "
                                    "such as administrative service accounts in kube-system."
                                ),
                                exploit_steps=[
                                    "POST /api/v1/namespaces/kube-system/serviceaccounts/<admin-sa>/token.",
                                    "Use returned bearer token to authenticate with cluster-admin privileges.",
                                ],
                                remediation_guidance="Do not grant serviceaccounts/token create verb across multiple namespaces.",
                            )
                        )

        return paths

    def export_graph_json(self) -> dict[str, Any]:
        """
        Export RBAC graph nodes and edges in standard Cytoscape JSON format
        for rich interactive dashboard rendering.
        """
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        node_ids: set[str] = set()

        def _add_node(nid: str, label: str, ntype: str, severity: str = "LOW") -> None:
            if nid not in node_ids:
                node_ids.add(nid)
                nodes.append(
                    {
                        "data": {
                            "id": nid,
                            "label": label,
                            "type": ntype,
                            "severity": severity,
                        }
                    }
                )

        # 1. Add Subject nodes
        for sub in self.subjects:
            nid = f"sub_{sub.kind}_{sub.namespace}_{sub.name}"
            _add_node(nid, f"{sub.kind}: {sub.name}", "subject", "INFO")

        # 2. Add Role nodes
        for role in self.roles.values():
            nid = f"role_{'cluster_' if role.is_cluster_role else ''}{role.namespace}_{role.name}"
            _add_node(
                nid,
                f"{'ClusterRole' if role.is_cluster_role else 'Role'}: {role.name}",
                "role",
                "HIGH" if "admin" in role.name.lower() else "LOW",
            )

        # 3. Add Binding edges
        for b in self.role_bindings:
            role_nid = (
                f"role_cluster__{b.role_name}"
                if b.role_kind == "ClusterRole"
                else f"role_{b.namespace}_{b.role_name}"
            )
            for sub in b.subjects:
                sub_nid = f"sub_{sub.kind}_{sub.namespace}_{sub.name}"
                edges.append(
                    {
                        "data": {
                            "id": f"edge_{sub_nid}_{role_nid}",
                            "source": sub_nid,
                            "target": role_nid,
                            "label": f"Bound by {b.name}",
                        }
                    }
                )

        # 4. Add Escalation target nodes and attack edges
        escalation_paths = self.analyze_privilege_escalation()
        for idx, path in enumerate(escalation_paths):
            sub = path.source_subject
            sub_nid = f"sub_{sub.kind}_{sub.namespace}_{sub.name}"
            target_nid = f"target_{path.escalation_vector}_{idx}"
            _add_node(
                target_nid,
                f"TARGET: {path.target_role}",
                "escalation_target",
                path.severity.value,
            )
            edges.append(
                {
                    "data": {
                        "id": f"attack_edge_{sub_nid}_{target_nid}",
                        "source": sub_nid,
                        "target": target_nid,
                        "label": path.escalation_vector.value,
                        "is_attack_vector": True,
                        "severity": path.severity.value,
                    }
                }
            )

        return {"nodes": nodes, "edges": edges}
