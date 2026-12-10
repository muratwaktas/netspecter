"""
NetSpecter Cloud-Native & Kubernetes Infrastructure Security Suite (KubeSpecter).
Enterprise-grade Kubernetes Security Posture Management (KSPM), RBAC Attack Pathfinder,
Container Breakout & Pod Security Standard (PSS) Engine, CIS Benchmark Assessor,
and NetworkPolicy Multi-Tenant Isolation Simulator.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from netspecter.core.models import RiskSeverity, WebFinding


class K8sResourceType(StrEnum):
    """Kubernetes API Resource Types."""

    POD = "Pod"
    DEPLOYMENT = "Deployment"
    DAEMONSET = "DaemonSet"
    STATEFULSET = "StatefulSet"
    JOB = "Job"
    CRONJOB = "CronJob"
    SERVICE_ACCOUNT = "ServiceAccount"
    ROLE = "Role"
    CLUSTER_ROLE = "ClusterRole"
    ROLE_BINDING = "RoleBinding"
    CLUSTER_ROLE_BINDING = "ClusterRoleBinding"
    NETWORK_POLICY = "NetworkPolicy"
    MUTATING_WEBHOOK = "MutatingWebhookConfiguration"
    VALIDATING_WEBHOOK = "ValidatingWebhookConfiguration"
    SECRET = "Secret"
    CONFIG_MAP = "ConfigMap"
    NAMESPACE = "Namespace"
    NODE = "Node"
    INGRESS = "Ingress"


class PodSecurityStandardLevel(StrEnum):
    """Kubernetes Pod Security Standard (PSS) Levels."""

    PRIVILEGED = "privileged"
    BASELINE = "baseline"
    RESTRICTED = "restricted"


class RBACVerb(StrEnum):
    """Standard Kubernetes RBAC API Verbs."""

    GET = "get"
    LIST = "list"
    WATCH = "watch"
    CREATE = "create"
    UPDATE = "update"
    PATCH = "patch"
    DELETE = "delete"
    DELETE_COLLECTION = "deletecollection"
    IMPERSONATE = "impersonate"
    BIND = "bind"
    ESCALATE = "escalate"
    ALL = "*"


class RBACEscalationVector(StrEnum):
    """Known Kubernetes RBAC Privilege Escalation Vectors."""

    WILDCARD_ADMIN = "wildcard_cluster_admin"
    BIND_ESCALATE = "role_bind_or_escalate"
    IMPERSONATE_USER_OR_GROUP = "user_or_group_impersonation"
    SECRET_STEALER = "secrets_reader"
    POD_EXEC_BREAKOUT = "pod_exec_or_attach"
    PRIVILEGED_POD_CREATION = "privileged_workload_creation"
    NODE_PROXY_TAKEOVER = "node_proxy_kubelet_access"
    CSR_APPROVER_MINTER = "csr_approval_cert_minting"
    WEBHOOK_MUTATOR_BACKDOOR = "mutating_webhook_interception"
    TOKEN_REQUEST_CREATION = "serviceaccount_token_request"
    DAEMONSET_TAKEOVER = "daemonset_host_execution"


class ContainerEscapeVector(StrEnum):
    """Container Breakout & Host Takeover Vectors."""

    PRIVILEGED_CONTAINER = "privileged_flag_host_access"
    HOST_PID_INJECTION = "host_pid_namespace_ptrace"
    HOST_IPC_MEMORY = "host_ipc_shared_memory"
    HOST_NETWORK_SNIFFING = "host_network_packet_capture"
    HOSTPATH_ROOT_MOUNT = "hostpath_root_filesystem_mount"
    HOSTPATH_DOCKER_SOCKET = "docker_socket_mount_breakout"
    HOSTPATH_CONTAINERD_SOCKET = "containerd_socket_mount_breakout"
    CAP_SYS_ADMIN = "cap_sys_admin_cgroup_escape"
    CAP_NET_ADMIN = "cap_net_admin_arp_spoofing"
    CAP_SYS_PTRACE = "cap_sys_ptrace_process_injection"
    CAP_SYS_MODULE = "cap_sys_module_kernel_injection"
    CAP_DAC_OVERRIDE = "cap_dac_override_file_bypass"
    UNCONFINED_SECCOMP = "disabled_seccomp_profile"
    UNCONFINED_APPARMOR = "disabled_apparmor_profile"
    MUTABLE_ROOT_FILESYSTEM = "writable_root_filesystem"
    PROCMOUNT_UNMASKED = "unmasked_proc_subsystem"


class CISBenchmarkSection(StrEnum):
    """CIS Kubernetes Benchmark Sections."""

    CONTROL_PLANE_API_SERVER = "1.1_control_plane_api_server"
    CONTROL_PLANE_CONTROLLER = "1.2_control_plane_controller_manager"
    CONTROL_PLANE_SCHEDULER = "1.3_control_plane_scheduler"
    ETCD_CONFIG = "2.1_etcd_configuration"
    CONTROL_PLANE_CONFIG = "3.1_control_plane_configuration"
    WORKER_KUBELET = "4.1_worker_node_kubelet"
    POLICIES_RBAC = "5.1_policies_rbac"
    POLICIES_POD_SECURITY = "5.2_policies_pod_security"
    POLICIES_NETWORK = "5.3_policies_network"
    POLICIES_SECRETS = "5.4_policies_secrets"


class K8sSubject(BaseModel):
    """Subject within RoleBinding or ClusterRoleBinding."""

    model_config = ConfigDict(frozen=True)
    kind: str = Field(description="Subject kind: User, Group, or ServiceAccount")
    name: str = Field(description="Subject name")
    namespace: str = Field(default="", description="Namespace for ServiceAccount")
    api_group: str = Field(default="", description="APIGroup for User or Group")


class K8sPolicyRule(BaseModel):
    """Individual RBAC policy rule."""

    model_config = ConfigDict(frozen=True)
    verbs: list[str] = Field(default_factory=list)
    api_groups: list[str] = Field(default_factory=list)
    resources: list[str] = Field(default_factory=list)
    resource_names: list[str] = Field(default_factory=list)
    non_resource_urls: list[str] = Field(default_factory=list)


class K8sRole(BaseModel):
    """Kubernetes Role or ClusterRole definition."""

    model_config = ConfigDict(frozen=True)
    name: str
    namespace: str = ""  # Empty indicates ClusterRole
    is_cluster_role: bool = False
    rules: list[K8sPolicyRule] = Field(default_factory=list)
    labels: dict[str, str] = Field(default_factory=dict)
    annotations: dict[str, str] = Field(default_factory=dict)


class K8sRoleBinding(BaseModel):
    """Kubernetes RoleBinding or ClusterRoleBinding definition."""

    model_config = ConfigDict(frozen=True)
    name: str
    namespace: str = ""  # Empty indicates ClusterRoleBinding
    is_cluster_binding: bool = False
    role_kind: str = "ClusterRole"  # Role or ClusterRole
    role_name: str
    subjects: list[K8sSubject] = Field(default_factory=list)


class K8sSecurityContext(BaseModel):
    """SecurityContext specification for Pod or Container."""

    privileged: bool = False
    run_as_user: int | None = None
    run_as_group: int | None = None
    run_as_non_root: bool | None = None
    read_only_root_filesystem: bool | None = None
    allow_privilege_escalation: bool | None = None
    capabilities_add: list[str] = Field(default_factory=list)
    capabilities_drop: list[str] = Field(default_factory=list)
    seccomp_profile_type: str | None = None
    apparmor_profile: str | None = None
    proc_mount: str | None = None


class K8sVolumeMount(BaseModel):
    """Volume mount within container."""

    name: str
    mount_path: str
    read_only: bool = False
    sub_path: str = ""


class K8sVolume(BaseModel):
    """Volume definition in PodSpec."""

    name: str
    host_path: str | None = None
    host_path_type: str | None = None
    empty_dir: bool = False
    secret_name: str | None = None
    config_map_name: str | None = None
    persistent_volume_claim: str | None = None


class K8sContainerSpec(BaseModel):
    """Container specification."""

    name: str
    image: str
    image_pull_policy: str = "IfNotPresent"
    command: list[str] = Field(default_factory=list)
    args: list[str] = Field(default_factory=list)
    security_context: K8sSecurityContext = Field(default_factory=K8sSecurityContext)
    volume_mounts: list[K8sVolumeMount] = Field(default_factory=list)
    env_vars: dict[str, str] = Field(default_factory=dict)
    cpu_limit: str | None = None
    memory_limit: str | None = None
    cpu_request: str | None = None
    memory_request: str | None = None


class K8sPodWorkload(BaseModel):
    """Workload representation (Pod, Deployment, DaemonSet, etc.)."""

    id: str = Field(default_factory=lambda: str(uuid4()))
    kind: str
    name: str
    namespace: str = "default"
    labels: dict[str, str] = Field(default_factory=dict)
    service_account_name: str = "default"
    automount_service_account_token: bool = True
    host_network: bool = False
    host_pid: bool = False
    host_ipc: bool = False
    containers: list[K8sContainerSpec] = Field(default_factory=list)
    init_containers: list[K8sContainerSpec] = Field(default_factory=list)
    volumes: list[K8sVolume] = Field(default_factory=list)
    pod_security_context: K8sSecurityContext = Field(default_factory=K8sSecurityContext)
    node_name: str | None = None
    node_selector: dict[str, str] = Field(default_factory=dict)


class K8sNetworkPolicyPeer(BaseModel):
    """Peer in NetworkPolicy ingress/egress rule."""

    pod_selector: dict[str, str] | None = None
    namespace_selector: dict[str, str] | None = None
    ip_block_cidr: str | None = None
    ip_block_except: list[str] = Field(default_factory=list)


class K8sNetworkPolicyPort(BaseModel):
    """Port in NetworkPolicy rule."""

    protocol: str = "TCP"
    port: int | str | None = None
    end_port: int | None = None


class K8sNetworkPolicyRule(BaseModel):
    """Ingress or Egress rule in NetworkPolicy."""

    ports: list[K8sNetworkPolicyPort] = Field(default_factory=list)
    from_peers: list[K8sNetworkPolicyPeer] = Field(default_factory=list)
    to_peers: list[K8sNetworkPolicyPeer] = Field(default_factory=list)


class K8sNetworkPolicy(BaseModel):
    """Kubernetes NetworkPolicy resource."""

    name: str
    namespace: str
    pod_selector: dict[str, str] = Field(default_factory=dict)
    policy_types: list[str] = Field(default_factory=lambda: ["Ingress"])  # Ingress, Egress
    ingress_rules: list[K8sNetworkPolicyRule] = Field(default_factory=list)
    egress_rules: list[K8sNetworkPolicyRule] = Field(default_factory=list)


class RBACEscalationPath(BaseModel):
    """Discovered RBAC Privilege Escalation Path."""

    id: str = Field(default_factory=lambda: str(uuid4()))
    source_subject: K8sSubject
    target_role: str
    escalation_vector: RBACEscalationVector
    severity: RiskSeverity = RiskSeverity.HIGH
    hops: list[str] = Field(default_factory=list)
    description: str
    exploit_steps: list[str] = Field(default_factory=list)
    remediation_guidance: str
    cve_reference: str | None = None


class ContainerBreakoutRisk(BaseModel):
    """Identified container breakout / escape risk."""

    id: str = Field(default_factory=lambda: str(uuid4()))
    workload_kind: str
    workload_name: str
    namespace: str
    container_name: str
    vector: ContainerEscapeVector
    severity: RiskSeverity
    pss_level_violated: PodSecurityStandardLevel
    impact: str
    mitigation: str
    host_evidence: str = ""


class CISBenchmarkItem(BaseModel):
    """Single evaluated CIS Kubernetes Benchmark rule."""

    id: str
    section: CISBenchmarkSection
    title: str
    description: str
    rationale: str
    audit_procedure: str
    remediation: str
    severity: RiskSeverity
    status: str = "FAIL"  # PASS, FAIL, WARN, MANUAL
    actual_value: str = ""
    expected_value: str = ""


class NetworkPolicyAuditResult(BaseModel):
    """Multi-tenant network isolation audit result."""

    namespace: str
    has_default_deny_ingress: bool = False
    has_default_deny_egress: bool = False
    total_pods: int = 0
    protected_pods: int = 0
    unprotected_pods: list[str] = Field(default_factory=list)
    cloud_metadata_accessible: bool = True
    cross_namespace_leakage_risk: bool = True
    isolation_score: float = 0.0  # 0.0 to 100.0


class AdmissionWebhookRisk(BaseModel):
    """Risk associated with Admission Webhook."""

    name: str
    webhook_type: str  # Mutating or Validating
    service_namespace: str
    service_name: str
    failure_policy: str  # Fail or Ignore
    intercepts_system_namespaces: bool = False
    missing_ca_bundle: bool = False
    severity: RiskSeverity = RiskSeverity.MEDIUM
    description: str = ""
    remediation: str = ""


class K8sAuditReport(BaseModel):
    """Comprehensive Kubernetes Security Audit Report."""

    id: str = Field(default_factory=lambda: str(uuid4()))
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    cluster_name: str = "k8s-cluster"
    kubernetes_version: str = "v1.30.0"
    total_namespaces_scanned: int = 0
    total_workloads_scanned: int = 0
    total_rbac_bindings_scanned: int = 0
    overall_risk_score: float = 0.0  # 0.0 (clean) to 100.0 (compromised)
    cis_compliance_rate: float = 0.0  # percentage passed
    pss_restricted_compliance_rate: float = 0.0

    rbac_escalation_paths: list[RBACEscalationPath] = Field(default_factory=list)
    container_breakout_risks: list[ContainerBreakoutRisk] = Field(default_factory=list)
    cis_benchmark_results: list[CISBenchmarkItem] = Field(default_factory=list)
    network_policy_audits: list[NetworkPolicyAuditResult] = Field(default_factory=list)
    webhook_risks: list[AdmissionWebhookRisk] = Field(default_factory=list)
    core_findings: list[WebFinding] = Field(default_factory=list)
    remediation_manifests: dict[str, str] = Field(default_factory=dict)

    def to_web_findings(self) -> list[WebFinding]:
        """Convert or return core findings as standard NetSpecter WebFindings."""
        return list(self.core_findings)
