"""
NetSpecter CIS Kubernetes Benchmark Automated Compliance Assessor.
Automates evaluation of CIS Kubernetes Benchmark v1.8/v1.9 specifications across
API Server, Controller Manager, Scheduler, etcd, Kubelet, and Cluster Policies.
"""

from __future__ import annotations

import logging
from typing import Any

from netspecter.core.models import RiskSeverity
from netspecter.k8s.models import CISBenchmarkItem, CISBenchmarkSection

logger = logging.getLogger("netspecter.k8s.cis_benchmark")


class CISKubernetesBenchmarkEngine:
    """
    Automated CIS Kubernetes Benchmark evaluation engine.
    Assesses cluster configuration flags, kubelet parameters, and manifest settings.
    """

    def __init__(self) -> None:
        self.api_server_args: dict[str, str] = {}
        self.controller_args: dict[str, str] = {}
        self.scheduler_args: dict[str, str] = {}
        self.kubelet_config: dict[str, Any] = {}
        self.etcd_args: dict[str, str] = {}

    def load_control_plane_flags(
        self,
        api_server: dict[str, str] | None = None,
        controller_manager: dict[str, str] | None = None,
        scheduler: dict[str, str] | None = None,
        kubelet: dict[str, Any] | None = None,
        etcd: dict[str, str] | None = None,
    ) -> None:
        """Load component command-line arguments and configuration dictionaries."""
        if api_server:
            self.api_server_args.update(api_server)
        if controller_manager:
            self.controller_args.update(controller_manager)
        if scheduler:
            self.scheduler_args.update(scheduler)
        if kubelet:
            self.kubelet_config.update(kubelet)
        if etcd:
            self.etcd_args.update(etcd)

    def load_from_manifests(self, manifest_items: list[dict[str, Any]]) -> None:
        """Extract component flags from static pod manifests (e.g. /etc/kubernetes/manifests)."""
        for item in manifest_items:
            metadata = item.get("metadata", {})
            name = metadata.get("name", "")
            containers = item.get("spec", {}).get("containers", [])

            for c in containers:
                args_list = c.get("command", []) + c.get("args", [])
                args_dict = self._parse_flags_list(args_list)

                if "kube-apiserver" in name or "apiserver" in c.get("name", ""):
                    self.api_server_args.update(args_dict)
                elif "kube-controller-manager" in name or "controller" in c.get("name", ""):
                    self.controller_args.update(args_dict)
                elif "kube-scheduler" in name or "scheduler" in c.get("name", ""):
                    self.scheduler_args.update(args_dict)
                elif "etcd" in name or "etcd" in c.get("name", ""):
                    self.etcd_args.update(args_dict)

    @staticmethod
    def _parse_flags_list(args_list: list[str]) -> dict[str, str]:
        flags: dict[str, str] = {}
        for arg in args_list:
            if arg.startswith("--"):
                parts = arg[2:].split("=", 1)
                key = parts[0]
                val = parts[1] if len(parts) > 1 else "true"
                flags[key] = val
        return flags

    def evaluate_all(self) -> list[CISBenchmarkItem]:
        """Run all CIS Kubernetes Benchmark compliance checks."""
        results: list[CISBenchmarkItem] = []
        results.extend(self._evaluate_api_server())
        results.extend(self._evaluate_controller_manager())
        results.extend(self._evaluate_scheduler())
        results.extend(self._evaluate_etcd())
        results.extend(self._evaluate_kubelet())
        return results

    def _evaluate_api_server(self) -> list[CISBenchmarkItem]:
        items: list[CISBenchmarkItem] = []

        # 1.1.1 Anonymous Requests
        anon = self.api_server_args.get("anonymous-auth", "true").lower()
        passed = anon == "false"
        items.append(
            CISBenchmarkItem(
                id="CIS-1.1.1",
                section=CISBenchmarkSection.CONTROL_PLANE_API_SERVER,
                title="Ensure that the --anonymous-auth argument is set to false",
                description="Disables unauthenticated anonymous requests to the API server.",
                rationale="Anonymous access allows unauthenticated attackers to discover cluster versions and exposed APIs.",
                audit_procedure="Check if --anonymous-auth=false is set on kube-apiserver.",
                remediation="Edit /etc/kubernetes/manifests/kube-apiserver.yaml and set '--anonymous-auth=false'.",
                severity=RiskSeverity.HIGH,
                status="PASS" if passed else "FAIL",
                actual_value=f"--anonymous-auth={anon}",
                expected_value="--anonymous-auth=false",
            )
        )

        # 1.1.2 Basic Authentication
        basic_auth = self.api_server_args.get("basic-auth-file")
        passed = basic_auth is None
        items.append(
            CISBenchmarkItem(
                id="CIS-1.1.2",
                section=CISBenchmarkSection.CONTROL_PLANE_API_SERVER,
                title="Ensure that the --basic-auth-file argument is not set",
                description="Prevents use of basic static password authentication.",
                rationale="Basic auth transmits credentials with weak protection and does not support token revocation.",
                audit_procedure="Verify --basic-auth-file is absent from kube-apiserver arguments.",
                remediation="Remove the '--basic-auth-file' argument from the kube-apiserver pod specification.",
                severity=RiskSeverity.HIGH,
                status="PASS" if passed else "FAIL",
                actual_value=f"basic-auth-file={basic_auth}" if basic_auth else "Not Set",
                expected_value="Not Set",
            )
        )

        # 1.1.3 Token Auth File
        token_auth = self.api_server_args.get("token-auth-file")
        passed = token_auth is None
        items.append(
            CISBenchmarkItem(
                id="CIS-1.1.3",
                section=CISBenchmarkSection.CONTROL_PLANE_API_SERVER,
                title="Ensure that the --token-auth-file argument is not set",
                description="Prevents static token authentication.",
                rationale="Static token files cannot be rotated without cluster restart.",
                audit_procedure="Verify --token-auth-file is absent.",
                remediation="Remove '--token-auth-file' from kube-apiserver arguments.",
                severity=RiskSeverity.HIGH,
                status="PASS" if passed else "FAIL",
                actual_value=f"token-auth-file={token_auth}" if token_auth else "Not Set",
                expected_value="Not Set",
            )
        )

        # 1.1.4 Insecure Port
        insecure_port = self.api_server_args.get("insecure-port", "0")
        passed = insecure_port == "0"
        items.append(
            CISBenchmarkItem(
                id="CIS-1.1.4",
                section=CISBenchmarkSection.CONTROL_PLANE_API_SERVER,
                title="Ensure that the --insecure-port argument is set to 0",
                description="Disables unauthenticated, unencrypted HTTP port (default 8080).",
                rationale="Insecure port bypasses all authentication, authorization, and audit logging.",
                audit_procedure="Verify --insecure-port=0 is configured.",
                remediation="Set '--insecure-port=0' in kube-apiserver manifest.",
                severity=RiskSeverity.CRITICAL,
                status="PASS" if passed else "FAIL",
                actual_value=f"--insecure-port={insecure_port}",
                expected_value="--insecure-port=0",
            )
        )

        # 1.1.5 Kubelet HTTPS Communication
        kubelet_https = self.api_server_args.get("kubelet-https", "true").lower()
        passed = kubelet_https == "true"
        items.append(
            CISBenchmarkItem(
                id="CIS-1.1.5",
                section=CISBenchmarkSection.CONTROL_PLANE_API_SERVER,
                title="Ensure that the --kubelet-https argument is set to true",
                description="Enforces TLS encryption for connections between API server and Kubelets.",
                rationale="Unencrypted Kubelet traffic allows eavesdropping and tampering with pod logs and exec sessions.",
                audit_procedure="Check if --kubelet-https=true.",
                remediation="Set '--kubelet-https=true' in kube-apiserver manifest.",
                severity=RiskSeverity.HIGH,
                status="PASS" if passed else "FAIL",
                actual_value=f"--kubelet-https={kubelet_https}",
                expected_value="--kubelet-https=true",
            )
        )

        # 1.1.6 Authorization Mode Node,RBAC
        auth_mode = self.api_server_args.get("authorization-mode", "")
        passed = "Node" in auth_mode and "RBAC" in auth_mode and "AlwaysAllow" not in auth_mode
        items.append(
            CISBenchmarkItem(
                id="CIS-1.1.6",
                section=CISBenchmarkSection.CONTROL_PLANE_API_SERVER,
                title="Ensure that the --authorization-mode argument includes Node,RBAC",
                description="Enforces Node and RBAC authorization while forbidding AlwaysAllow.",
                rationale="Node authorization restricts Kubelet privileges to its own pods, preventing cluster-wide compromise.",
                audit_procedure="Verify --authorization-mode includes Node,RBAC and excludes AlwaysAllow.",
                remediation="Set '--authorization-mode=Node,RBAC' in kube-apiserver manifest.",
                severity=RiskSeverity.CRITICAL,
                status="PASS" if passed else "FAIL",
                actual_value=f"--authorization-mode={auth_mode or 'Default'}",
                expected_value="--authorization-mode=Node,RBAC",
            )
        )

        # 1.1.7 Audit Log Path
        audit_log = self.api_server_args.get("audit-log-path")
        passed = audit_log is not None and len(audit_log) > 0
        items.append(
            CISBenchmarkItem(
                id="CIS-1.1.7",
                section=CISBenchmarkSection.CONTROL_PLANE_API_SERVER,
                title="Ensure that the --audit-log-path argument is set",
                description="Enables security auditing for all Kubernetes API actions.",
                rationale="Audit logs are essential for threat detection, incident response, and forensic analysis.",
                audit_procedure="Check if --audit-log-path is specified.",
                remediation="Configure '--audit-log-path=/var/log/kubernetes/audit.log' and specify '--audit-policy-file'.",
                severity=RiskSeverity.HIGH,
                status="PASS" if passed else "FAIL",
                actual_value=f"audit-log-path={audit_log}" if audit_log else "Not Configured",
                expected_value="--audit-log-path=/var/log/kubernetes/audit.log",
            )
        )

        # 1.1.8 Service Account Lookup
        sa_lookup = self.api_server_args.get("service-account-lookup", "true").lower()
        passed = sa_lookup == "true"
        items.append(
            CISBenchmarkItem(
                id="CIS-1.1.8",
                section=CISBenchmarkSection.CONTROL_PLANE_API_SERVER,
                title="Ensure that the --service-account-lookup argument is set to true",
                description="Validates that ServiceAccount tokens exist in etcd before authenticating.",
                rationale="Prevents deleted ServiceAccount tokens from remaining valid.",
                audit_procedure="Verify --service-account-lookup=true.",
                remediation="Set '--service-account-lookup=true' in kube-apiserver manifest.",
                severity=RiskSeverity.MEDIUM,
                status="PASS" if passed else "FAIL",
                actual_value=f"--service-account-lookup={sa_lookup}",
                expected_value="--service-account-lookup=true",
            )
        )

        return items

    def _evaluate_controller_manager(self) -> list[CISBenchmarkItem]:
        items: list[CISBenchmarkItem] = []

        # 1.2.1 Service Account Credentials
        use_sa_creds = self.controller_args.get("use-service-account-credentials", "true").lower()
        passed = use_sa_creds == "true"
        items.append(
            CISBenchmarkItem(
                id="CIS-1.2.1",
                section=CISBenchmarkSection.CONTROL_PLANE_CONTROLLER,
                title="Ensure that the --use-service-account-credentials argument is set to true",
                description="Configures each controller loop with individual service account tokens.",
                rationale="Enforces least privilege across internal control loops rather than shared superuser privileges.",
                audit_procedure="Check if --use-service-account-credentials=true is set on kube-controller-manager.",
                remediation="Set '--use-service-account-credentials=true' in controller-manager pod manifest.",
                severity=RiskSeverity.HIGH,
                status="PASS" if passed else "FAIL",
                actual_value=f"--use-service-account-credentials={use_sa_creds}",
                expected_value="--use-service-account-credentials=true",
            )
        )

        # 1.2.2 Root CA File
        root_ca = self.controller_args.get("root-ca-file")
        passed = root_ca is not None and len(root_ca) > 0
        items.append(
            CISBenchmarkItem(
                id="CIS-1.2.2",
                section=CISBenchmarkSection.CONTROL_PLANE_CONTROLLER,
                title="Ensure that the --root-ca-file argument is set",
                description="Specifies CA bundle for verifying API server certificates.",
                rationale="Allows pods and controllers to verify API server authenticity without insecure TLS bypass.",
                audit_procedure="Check if --root-ca-file is set.",
                remediation="Set '--root-ca-file=/etc/kubernetes/pki/ca.crt' in controller-manager pod manifest.",
                severity=RiskSeverity.MEDIUM,
                status="PASS" if passed else "FAIL",
                actual_value=f"root-ca-file={root_ca}" if root_ca else "Not Configured",
                expected_value="--root-ca-file=/etc/kubernetes/pki/ca.crt",
            )
        )

        return items

    def _evaluate_scheduler(self) -> list[CISBenchmarkItem]:
        items: list[CISBenchmarkItem] = []

        # 1.3.1 Profiling
        profiling = self.scheduler_args.get("profiling", "false").lower()
        passed = profiling == "false"
        items.append(
            CISBenchmarkItem(
                id="CIS-1.3.1",
                section=CISBenchmarkSection.CONTROL_PLANE_SCHEDULER,
                title="Ensure that the --profiling argument is set to false",
                description="Disables profiling endpoints on kube-scheduler.",
                rationale="Profiling endpoints can disclose internal memory structures and system information.",
                audit_procedure="Check if --profiling=false.",
                remediation="Set '--profiling=false' in kube-scheduler pod manifest.",
                severity=RiskSeverity.LOW,
                status="PASS" if passed else "FAIL",
                actual_value=f"--profiling={profiling}",
                expected_value="--profiling=false",
            )
        )

        return items

    def _evaluate_etcd(self) -> list[CISBenchmarkItem]:
        items: list[CISBenchmarkItem] = []

        # 2.1.1 Client Cert Authentication
        client_cert = self.etcd_args.get("client-cert-auth", "true").lower()
        cert_file = self.etcd_args.get("cert-file")
        key_file = self.etcd_args.get("key-file")
        passed = client_cert == "true" and cert_file is not None and key_file is not None
        items.append(
            CISBenchmarkItem(
                id="CIS-2.1.1",
                section=CISBenchmarkSection.ETCD_CONFIG,
                title="Ensure that the --client-cert-auth argument is set to true for etcd",
                description="Enforces mTLS client certificate authentication on etcd.",
                rationale="etcd stores the complete state and secrets of the cluster; unauthenticated access grants total compromise.",
                audit_procedure="Verify --client-cert-auth=true and TLS certificates are configured.",
                remediation="Configure '--client-cert-auth=true' along with '--cert-file' and '--key-file' on etcd.",
                severity=RiskSeverity.CRITICAL,
                status="PASS" if passed else "FAIL",
                actual_value=f"client-cert-auth={client_cert}, cert-file={cert_file or 'None'}",
                expected_value="--client-cert-auth=true with valid certificates",
            )
        )

        return items

    def _evaluate_kubelet(self) -> list[CISBenchmarkItem]:
        items: list[CISBenchmarkItem] = []

        # 4.1.1 Kubelet Anonymous Authentication
        auth = self.kubelet_config.get("authentication", {})
        anon = auth.get("anonymous", {}).get("enabled", True)
        passed = anon is False
        items.append(
            CISBenchmarkItem(
                id="CIS-4.1.1",
                section=CISBenchmarkSection.WORKER_KUBELET,
                title="Ensure that the Kubelet anonymous authentication is disabled",
                description="Disables anonymous access to Kubelet 10250 port.",
                rationale="Anonymous Kubelet access allows arbitrary command execution inside containers on the node.",
                audit_procedure="Check kubelet config: authentication.anonymous.enabled=false.",
                remediation="In Kubelet config.yaml, set 'authentication.anonymous.enabled: false'.",
                severity=RiskSeverity.CRITICAL,
                status="PASS" if passed else "FAIL",
                actual_value=f"anonymous.enabled={anon}",
                expected_value="authentication.anonymous.enabled: false",
            )
        )

        # 4.1.2 Kubelet Authorization Mode Webhook
        authz = self.kubelet_config.get("authorization", {})
        mode = authz.get("mode", "AlwaysAllow")
        passed = mode == "Webhook"
        items.append(
            CISBenchmarkItem(
                id="CIS-4.1.2",
                section=CISBenchmarkSection.WORKER_KUBELET,
                title="Ensure that the Kubelet authorization.mode is set to Webhook",
                description="Delegates Kubelet API authorization decisions to API server RBAC.",
                rationale="Prevents unauthenticated or under-privileged accounts from calling Kubelet sub-endpoints.",
                audit_procedure="Check kubelet config: authorization.mode=Webhook.",
                remediation="In Kubelet config.yaml, set 'authorization.mode: Webhook'.",
                severity=RiskSeverity.CRITICAL,
                status="PASS" if passed else "FAIL",
                actual_value=f"authorization.mode={mode}",
                expected_value="authorization.mode: Webhook",
            )
        )

        # 4.1.3 Kubelet Read-Only Port 0
        read_only_port = self.kubelet_config.get("readOnlyPort", 10255)
        passed = read_only_port == 0
        items.append(
            CISBenchmarkItem(
                id="CIS-4.1.3",
                section=CISBenchmarkSection.WORKER_KUBELET,
                title="Ensure that the Kubelet readOnlyPort is set to 0",
                description="Disables unauthenticated read-only Kubelet port 10255.",
                rationale="Port 10255 leaks all pod specs, environmental variables, and running containers.",
                audit_procedure="Check kubelet config: readOnlyPort: 0.",
                remediation="In Kubelet config.yaml, set 'readOnlyPort: 0'.",
                severity=RiskSeverity.HIGH,
                status="PASS" if passed else "FAIL",
                actual_value=f"readOnlyPort={read_only_port}",
                expected_value="readOnlyPort: 0",
            )
        )

        # 4.1.4 Protect Kernel Defaults
        protect_kernel = self.kubelet_config.get("protectKernelDefaults", False)
        passed = protect_kernel is True
        items.append(
            CISBenchmarkItem(
                id="CIS-4.1.4",
                section=CISBenchmarkSection.WORKER_KUBELET,
                title="Ensure that the Kubelet protectKernelDefaults is set to true",
                description="Prevents Kubelet from overriding kernel sysctl parameters.",
                rationale="Protects tuned host kernel security parameters from being weakened by Kubelet.",
                audit_procedure="Check kubelet config: protectKernelDefaults: true.",
                remediation="In Kubelet config.yaml, set 'protectKernelDefaults: true'.",
                severity=RiskSeverity.MEDIUM,
                status="PASS" if passed else "FAIL",
                actual_value=f"protectKernelDefaults={protect_kernel}",
                expected_value="protectKernelDefaults: true",
            )
        )

        return items
