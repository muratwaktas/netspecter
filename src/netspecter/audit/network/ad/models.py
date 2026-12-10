"""
NetSpecter Active Directory & Domain Security Data Models.
Comprehensive domain entity representations, UAC bitmasks, Security Descriptor
components, DACL Access Control Entries (ACEs), graph edges, and attack path metrics.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum, StrEnum
from typing import Any

from pydantic import BaseModel, Field


class ADNodeType(StrEnum):
    """Active Directory object classes represented as graph nodes."""

    DOMAIN = "Domain"
    USER = "User"
    GROUP = "Group"
    COMPUTER = "Computer"
    OU = "OU"
    GPO = "GPO"
    CONTAINER = "Container"
    CERT_TEMPLATE = "CertTemplate"
    CERT_AUTHORITY = "CertificateAuthority"
    HYBRID_IDENTITY = "HybridIdentity"


class ADEdgeType(StrEnum):
    """
    Active Directory graph relationship and privilege abuse edge types.
    Represents structural containment, group membership, and offensive DACL abuse primitives.
    """

    # Structural / Membership
    MEMBER_OF = "MemberOf"
    CONTAINS = "Contains"
    GP_LINK = "GPLink"

    # Direct Control / Object Takeover (DACL)
    GENERIC_ALL = "GenericAll"
    GENERIC_WRITE = "GenericWrite"
    WRITE_DACL = "WriteDacl"
    WRITE_OWNER = "WriteOwner"
    OWNER = "Owner"
    ALL_EXTENDED_RIGHTS = "AllExtendedRights"

    # Specific Target Abuse
    FORCE_CHANGE_PASSWORD = "ForceChangePassword"
    SELF_ADD_MEMBER = "Self_AddMember"
    WRITE_SPN = "WriteSPN"
    DCSYNC = "DCSync"

    # Session / Execution / Delegation
    ADMIN_TO = "AdminTo"
    HAS_SESSION = "HasSession"
    ALLOWED_TO_DELEGATE = "AllowedToDelegate"
    UNCONSTRAINED_DELEGATION = "UnconstrainedDelegation"
    CAN_RDP = "CanRDP"
    CAN_PS_REMOTE = "CanPSRemote"

    # Active Directory Certificate Services (AD CS) Abuse Primitives
    ENROLL_ESC1 = "Enroll_ESC1"
    ENROLL_ESC2 = "Enroll_ESC2"
    ENROLL_ESC3 = "Enroll_ESC3"
    WRITE_TEMPLATE_ESC4 = "WriteTemplate_ESC4"
    CA_SAN_ABUSE_ESC6 = "CASanAbuse_ESC6"
    NTLM_RELAY_ADCS_ESC8 = "NTLMRelayADCS_ESC8"
    GOLDEN_CERT = "GoldenCert"

    # Hybrid Identity / Entra ID Primitives
    SYNC_ACCOUNT_DCSYNC = "SyncAccount_DCSync"
    SEAMLESS_SSO_ABUSE = "SeamlessSSO_Abuse"

    # Kerberos Attack Primitives
    KERBEROAST = "Kerberoast"
    ASREP_ROAST = "ASREPRoast"


class UACFlags(int, Enum):
    """
    Active Directory userAccountControl (UAC) 32-bit flags.
    Reference: MS-SAMR Section 2.2.1.13
    """

    SCRIPT = 0x0001
    ACCOUNTDISABLE = 0x0002
    HOMEDIR_REQUIRED = 0x0008
    LOCKOUT = 0x0010
    PASSWD_NOTREQD = 0x0020
    PASSWD_CANT_CHANGE = 0x0040
    ENCRYPTED_TEXT_PWD_ALLOWED = 0x0080
    TEMP_DUPLICATE_ACCOUNT = 0x0100
    NORMAL_ACCOUNT = 0x0200
    INTERDOMAIN_TRUST_ACCOUNT = 0x0800
    WORKSTATION_TRUST_ACCOUNT = 0x1000
    SERVER_TRUST_ACCOUNT = 0x2000
    DONT_EXPIRE_PASSWORD = 0x10000
    MNS_LOGON_ACCOUNT = 0x20000
    SMARTCARD_REQUIRED = 0x40000
    TRUSTED_FOR_DELEGATION = 0x80000  # Unconstrained delegation
    NOT_DELEGATED = 0x100000  # Sensitive, cannot be delegated
    USE_DES_KEY_ONLY = 0x200000  # Weak crypto
    DONT_REQ_PREAUTH = 0x400000  # AS-REP Roasting candidate!
    PASSWORD_EXPIRED = 0x800000
    TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000  # Constrained delegation with protocol transition


class AceType(int, Enum):
    """Windows Access Control Entry (ACE) binary types (MS-DTYP 2.4.4.1)."""

    ACCESS_ALLOWED = 0x00
    ACCESS_DENIED = 0x01
    SYSTEM_AUDIT = 0x02
    ACCESS_ALLOWED_OBJECT = 0x05
    ACCESS_DENIED_OBJECT = 0x06


class StandardAccessRights(int, Enum):
    """Standard security descriptor access masks (MS-DTYP 2.4.3)."""

    DELETE = 0x00010000
    READ_CONTROL = 0x00020000
    WRITE_DAC = 0x00040000
    WRITE_OWNER = 0x00080000
    SYNCHRONIZE = 0x00100000
    GENERIC_ALL = 0x10000000
    GENERIC_EXECUTE = 0x20000000
    GENERIC_WRITE = 0x40000000
    GENERIC_READ = 0x80000000


class DSAccessRights(int, Enum):
    """Directory Services specific access rights (MS-ADTS 5.1.3.2)."""

    DS_CREATE_CHILD = 0x00000001
    DS_DELETE_CHILD = 0x00000002
    DS_LIST = 0x00000004
    DS_SELF = 0x00000008
    DS_READ_PROP = 0x00000010
    DS_WRITE_PROP = 0x00000020
    DS_DELETE_TREE = 0x00000040
    DS_LIST_OBJECT = 0x00000080
    DS_CONTROL_ACCESS = 0x00000100  # Extended rights (DCSync, ForceChangePassword, etc.)


# Well-Known Extended Rights GUIDs in Active Directory
EXTENDED_RIGHT_DCSYNC_GET_CHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
EXTENDED_RIGHT_DCSYNC_GET_CHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
EXTENDED_RIGHT_DCSYNC_GET_CHANGES_FILTERED = "89e95b76-444d-4c62-991a-0facbeda40b3"
EXTENDED_RIGHT_USER_FORCE_CHANGE_PASSWORD = "00299570-246d-11d0-a768-00aa006e0529"
EXTENDED_RIGHT_SELF_ADD_MEMBER = "bf9679c0-0de6-11d0-a285-00aa003049e2"


class ADACE(BaseModel):
    """Discretionary Access Control Entry (ACE) representation."""

    ace_type: AceType
    principal_sid: str
    mask: int
    inherited: bool = False
    object_type_guid: str | None = None
    inherited_object_type_guid: str | None = None
    resolved_rights: list[str] = Field(default_factory=list)


class ADSecurityDescriptor(BaseModel):
    """Parsed Windows Security Descriptor (Owner, Group, DACL)."""

    owner_sid: str | None = None
    group_sid: str | None = None
    dacl_present: bool = True
    dacl_count: int = 0
    aces: list[ADACE] = Field(default_factory=list)
    raw_sddl: str | None = None


class ADObject(BaseModel):
    """Base model for any Active Directory object representation."""

    object_sid: str
    sam_account_name: str
    distinguished_name: str = ""
    node_type: ADNodeType = ADNodeType.CONTAINER
    domain: str = ""
    description: str | None = None
    admin_count: int = 0
    is_high_value: bool = False
    security_descriptor: ADSecurityDescriptor | None = None
    extra_attributes: dict[str, Any] = Field(default_factory=dict)


class ADUser(ADObject):
    """Active Directory User Account."""

    node_type: ADNodeType = ADNodeType.USER
    user_account_control: int = 512
    service_principal_names: list[str] = Field(default_factory=list)
    member_of: list[str] = Field(default_factory=list)  # Group SIDs or DNs
    primary_group_sid: str | None = None
    pwd_last_set: datetime | None = None
    last_logon: datetime | None = None
    sid_history: list[str] = Field(default_factory=list)
    sensitive: bool = False
    dont_req_preauth: bool = False
    is_kerberoastable: bool = False
    is_asrep_roastable: bool = False
    unconstrained_delegation: bool = False
    constrained_delegation_targets: list[str] = Field(default_factory=list)


class ADGroup(ADObject):
    """Active Directory Security Group."""

    node_type: ADNodeType = ADNodeType.GROUP
    members: list[str] = Field(default_factory=list)  # Member SIDs
    member_of: list[str] = Field(default_factory=list)  # Parent group SIDs
    is_domain_admins: bool = False
    is_enterprise_admins: bool = False


class ADComputer(ADObject):
    """Active Directory Computer / Domain Controller."""

    node_type: ADNodeType = ADNodeType.COMPUTER
    dns_host_name: str | None = None
    operating_system: str | None = None
    is_domain_controller: bool = False
    unconstrained_delegation: bool = False
    allowed_to_delegate_to: list[str] = Field(default_factory=list)
    laps_enabled: bool = False
    has_laps_password: bool = False
    sessions: list[str] = Field(default_factory=list)  # Logged-on user SIDs
    local_admins: list[str] = Field(default_factory=list)  # SIDs with local admin


class ADOU(ADObject):
    """Active Directory Organizational Unit."""

    node_type: ADNodeType = ADNodeType.OU
    gpo_links: list[str] = Field(default_factory=list)
    child_objects: list[str] = Field(default_factory=list)


class ADGPO(ADObject):
    """Active Directory Group Policy Object."""

    node_type: ADNodeType = ADNodeType.GPO
    gpc_file_sys_path: str | None = None


class ADDomain(ADObject):
    """Active Directory Domain."""

    node_type: ADNodeType = ADNodeType.DOMAIN
    functional_level: str | None = None
    forest: str | None = None
    domain_controllers: list[str] = Field(default_factory=list)


class ADCertTemplate(ADObject):
    """Active Directory Certificate Services (AD CS) Certificate Template."""

    node_type: ADNodeType = ADNodeType.CERT_TEMPLATE
    schema_version: int = 2
    client_authentication: bool = False
    enrollee_supplies_subject: bool = False
    ekus: list[str] = Field(default_factory=list)
    enrollment_sids: list[str] = Field(default_factory=list)
    authorized_signatures_required: int = 0
    vulnerabilities: list[str] = Field(default_factory=list)


class ADCertAuthority(ADObject):
    """Active Directory Certificate Services (AD CS) Enterprise Certificate Authority."""

    node_type: ADNodeType = ADNodeType.CERT_AUTHORITY
    ca_name: str
    dns_host_name: str | None = None
    published_templates: list[str] = Field(default_factory=list)
    web_enrollment_url: str | None = None
    web_enrollment_http: bool = False
    has_san_flag_enabled: bool = False


class ADHybridIdentity(ADObject):
    """Entra ID / Azure AD Connect Hybrid Identity & Sync Account."""

    node_type: ADNodeType = ADNodeType.HYBRID_IDENTITY
    sync_type: str = "Azure AD Connect"
    is_sso_account: bool = False
    has_dcsync_rights: bool = False
    password_last_set: datetime | None = None
    key_age_days: int = 0


class ADEdge(BaseModel):
    """Directed graph relationship edge representing membership or attack primitive."""

    source_sid: str
    target_sid: str
    edge_type: ADEdgeType
    label: str
    is_inherited: bool = False
    weight: float = 1.0  # Exploit complexity / friction (lower is easier)
    remediation_advice: str | None = None
    exploit_primitive: str | None = None


class AttackStep(BaseModel):
    """Single hop within an escalation chain."""

    step_number: int
    from_sid: str
    from_name: str
    from_type: ADNodeType
    to_sid: str
    to_name: str
    to_type: ADNodeType
    edge_type: ADEdgeType
    description: str
    abuse_command: str | None = None


class AttackPath(BaseModel):
    """Full end-to-end exploit path from compromised principal to High-Value Target."""

    path_id: str
    source_sid: str
    source_name: str
    target_sid: str
    target_name: str
    hop_count: int
    risk_score: float  # 0.0 - 10.0
    steps: list[AttackStep]
    mitigation: str


class ChokePoint(BaseModel):
    """
    Critical graph intersection node or edge whose remediation severs
    the highest number of attack paths to High-Value Targets.
    """

    node_sid: str
    node_name: str
    node_type: ADNodeType
    paths_intersected: int
    impact_score: float
    recommendation: str


class ADAnalysisReport(BaseModel):
    """Comprehensive executive and technical Active Directory audit report."""

    domain_name: str
    domain_sid: str
    total_users: int = 0
    total_groups: int = 0
    total_computers: int = 0
    high_value_targets_count: int = 0
    kerberoastable_accounts: list[str] = Field(default_factory=list)
    asrep_roastable_accounts: list[str] = Field(default_factory=list)
    unconstrained_delegations: list[str] = Field(default_factory=list)
    weak_dacl_count: int = 0
    adcs_findings: list[Any] = Field(default_factory=list)
    kerberos_findings: list[Any] = Field(default_factory=list)
    hybrid_findings: list[Any] = Field(default_factory=list)
    attack_paths: list[AttackPath] = Field(default_factory=list)
    choke_points: list[ChokePoint] = Field(default_factory=list)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
