"""
NetSpecter Advanced EDR/AV Defense Evasion & Adversary Emulation Suite (SpecterEvasion).
Defines strongly-typed Pydantic v2 domain models for userland hooking detection,
direct/indirect syscall synthesis (Hell's Gate / Halo's Gate), NTDLL unhooking,
AMSI/ETW blinders, process injection recipes, LOLBAS attack vectors, and Sigma/EDR telemetry.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, Field

from netspecter.core.models import RiskSeverity, WebFinding


class EdrVendor(StrEnum):
    """Major Enterprise Endpoint Detection & Response (EDR) platforms."""

    CROWDSTRIKE_FALCON = "CrowdStrike Falcon"
    MICROSOFT_DEFENDER_FOR_ENDPOINT = "Microsoft Defender for Endpoint (MDE)"
    SENTINELONE_SINGULARITY = "SentinelOne Singularity"
    VMWARE_CARBON_BLACK = "VMware Carbon Black"
    PALO_ALTO_CORTEX_XDR = "Palo Alto Cortex XDR"
    SOPHOS_INTERCEPT_X = "Sophos Intercept X"
    GENERIC_AV = "Generic Antivirus / Windows Defender"


class SyscallArchitecture(StrEnum):
    """Underlying processor architecture for syscall stubs."""

    X86_64 = "x86_64"
    WOW64 = "wow64"
    ARM64 = "arm64"


class SyscallMethod(StrEnum):
    """Syscall invocation and System Service Number (SSN) resolution methodology."""

    DIRECT_SYSCALL = "direct_syscall"
    INDIRECT_SYSCALL = "indirect_syscall"
    HELLS_GATE = "hells_gate"
    HALOS_GATE = "halos_gate"
    TARTARUS_GATE = "tartarus_gate"
    FRESHY_CALLS = "freshy_calls"
    SYSCALLS_ALL_THE_WAY = "syscalls_all_the_way"


class HookingType(StrEnum):
    """Userland API hooking patterns injected by security sensors."""

    CLEAN = "clean"
    JMP_INSTRUCTION = "jmp_rel32_hook"
    MOV_RAX_JMP_RAX = "mov_rax_jmp_rax_hook"
    PUSH_RET = "push_ret_hook"
    HARDWARE_BREAKPOINT = "hardware_breakpoint"
    IAT_HOOK = "import_address_table_hook"
    INLINE_PATCH = "inline_trampoline_patch"


class UnhookingTechnique(StrEnum):
    """Techniques for purging EDR userland hooks from process memory."""

    DISK_OVERWRITE = "disk_ntdll_text_overwrite"
    KNOWN_DLLS_SECTION = "known_dlls_ntdll_section_map"
    PERUNS_FART = "peruns_fart_unhooking"
    PARALLEL_NTDLL = "parallel_ntdll_load"
    CUSTOM_MEMORY_MAPPING = "custom_manual_pe_mapping"


class AmsiEtwBypassTechnique(StrEnum):
    """AMSI and ETW telemetry blinding strategies."""

    AMSI_BUFFER_PATCH = "amsi_scan_buffer_patch"
    AMSI_OPEN_SESSION_PATCH = "amsi_open_session_patch"
    AMSI_HARDWARE_BP = "amsi_hardware_breakpoint_bypass"
    AMSI_COM_HIJACK = "amsi_com_server_hijack"
    ETW_EVENT_WRITE_PATCH = "etw_event_write_patch"
    ETW_TRACE_FILTER_BYPASS = "nt_trace_event_filter"
    ETW_REGISTRATION_CORRUPT = "etw_reg_handle_corruption"


class InjectionTechnique(StrEnum):
    """Process injection and execution harness archetypes."""

    EARLY_BIRD_APC = "early_bird_apc_queue"
    PROCESS_HOLLOWING = "process_hollowing_runpe"
    TRANSACTED_HOLLOWING = "transacted_hollowing_txf"
    MODULE_STOMPING = "module_stomping_dll_hollowing"
    THREAD_POOL_HIJACK = "thread_pool_worker_hijack"
    FIBER_INJECTION = "fiber_execution_context"
    PROCESS_DOPPELGANGING = "process_doppelganging"


class LolbasCategory(StrEnum):
    """Living-off-the-Land Binaries and Scripts (LOLBAS) functional category."""

    DOWNLOAD = "Download / Ingress Tool Transfer"
    EXECUTE = "Direct Execution / Proxy Execution"
    ENCODE_DECODE = "De-obfuscation / Payload Decoding"
    UAC_BYPASS = "Privilege Escalation / UAC Bypass"
    CREDENTIAL_DUMP = "Credential Dumping / Memory Access"
    LATERAL_MOVEMENT = "Lateral Movement / Remote Execution"
    PERSISTENCE = "Persistence / Autostart"


class SyscallStubDefinition(BaseModel):
    """Synthesized assembly stub for direct/indirect syscall execution."""

    api_name: str
    ssn: int
    ssn_hex: str
    method: SyscallMethod
    architecture: SyscallArchitecture = SyscallArchitecture.X86_64
    assembly_code: str
    shellcode_hex: str
    indirect_syscall_address: str | None = None
    evades_userland_hooks: bool = True
    cwe_id: str = "CWE-693"
    mitre_technique: str = "T1106: Native API"


class NtdllHookFinding(BaseModel):
    """Specific userland hook identified on an internal NT API function."""

    api_name: str
    virtual_address: str
    hooking_type: HookingType
    hook_destination: str
    hooking_module: str  # e.g., "csagent.dll", "atc.dll", "edr_driver.dll"
    original_bytes_hex: str
    hooked_bytes_hex: str
    is_evadable_via_syscall: bool = True


class UnhookingPlan(BaseModel):
    """Actionable plan and code recipe to purge hooks from NTDLL."""

    technique: UnhookingTechnique
    target_dll: str = "ntdll.dll"
    section_name: str = ".text"
    restore_bytes_count: int
    requires_disk_access: bool = False
    requires_page_protection_change: bool = True
    c_source_recipe: str
    powershell_recipe: str


class AmsiEtwBlinderRecipe(BaseModel):
    """Telemetry blinding implementation specification."""

    target_subsystem: str  # "AMSI" or "ETW"
    technique: AmsiEtwBypassTechnique
    target_function: str  # e.g. "AmsiScanBuffer", "EtwEventWrite"
    target_module: str  # "amsi.dll" or "ntdll.dll"
    patch_bytes_hex: str
    assembly_logic: str
    detection_avoidance_score: float  # 0.0 to 100.0
    powershell_oneliner: str
    c_harness_code: str


class InjectionRecipe(BaseModel):
    """Step-by-step process injection harness."""

    technique: InjectionTechnique
    target_host_process: str  # e.g. "svchost.exe", "RuntimeBroker.exe"
    memory_allocation_api: str  # "NtAllocateVirtualMemory" or "VirtualAllocEx"
    thread_execution_api: str  # "NtQueueApcThread" or "NtCreateThreadEx"
    bypasses_sysmon_id8: bool = True  # CreateRemoteThread detection bypass
    evades_call_stack_telemetry: bool = True
    mitre_attack: str = "T1055: Process Injection"
    implementation_harness: str


class LolbasVector(BaseModel):
    """Living-off-the-Land Binary or Script vector."""

    binary_name: str
    category: LolbasCategory
    full_path: str
    command_syntax: str
    simulated_payload_url: str
    mitre_technique: str
    mitre_tactic: str
    evades_applocker: bool = True
    evades_defender_atp: bool = False
    sysmon_event_ids: list[int] = Field(default_factory=lambda: [1])
    mitigation_rule: str


class SigmaRuleEvaluation(BaseModel):
    """Evaluation of an evasion mutation against a standard Sigma detection rule."""

    rule_id: str
    rule_title: str
    original_detection_field: str
    mutated_command: str
    mutation_technique: (
        str  # "caret_insertion", "env_var_slicing", "quote_concatenation", "wildcard_tokenization"
    )
    evades_rule: bool
    sysmon_event_id: int
    mitigation_advice: str


class EdrTelemetryAssessment(BaseModel):
    """Evaluation of attack path visibility against specific EDR capabilities."""

    vendor: EdrVendor
    kernel_callback_visibility: float  # 0.0 to 100.0 (high means EDR sees it)
    userland_hooking_dependency: float
    etw_ti_telemetry_reliance: float
    amsi_inspection_effectiveness: float
    overall_evasion_probability: float  # 0.0 (blocked) to 100.0 (completely stealthy)
    blind_spots: list[str] = Field(default_factory=list)
    hardening_recommendations: list[str] = Field(default_factory=list)


class EvasionSimulationReport(BaseModel):
    """Comprehensive EDR/AV Defense Evasion and Adversary Emulation Assessment Report."""

    id: str = Field(default_factory=lambda: f"evasion-{uuid4().hex[:8]}")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    target_hostname: str = "WORKSTATION-01"
    os_build: str = "Windows 11 Pro 23H2 (Build 22631)"
    active_edr: EdrVendor = EdrVendor.MICROSOFT_DEFENDER_FOR_ENDPOINT
    overall_evasion_score: float = 0.0  # 0.0 (fully blocked) to 100.0 (completely evasive)

    detected_hooks: list[NtdllHookFinding] = Field(default_factory=list)
    synthesized_syscalls: list[SyscallStubDefinition] = Field(default_factory=list)
    unhooking_plans: list[UnhookingPlan] = Field(default_factory=list)
    amsi_etw_recipes: list[AmsiEtwBlinderRecipe] = Field(default_factory=list)
    injection_recipes: list[InjectionRecipe] = Field(default_factory=list)
    tested_lolbas_vectors: list[LolbasVector] = Field(default_factory=list)
    sigma_mutations: list[SigmaRuleEvaluation] = Field(default_factory=list)
    edr_evaluations: list[EdrTelemetryAssessment] = Field(default_factory=list)
    core_findings: list[WebFinding] = Field(default_factory=list)
    hardening_playbook: dict[str, str] = Field(default_factory=dict)

    def to_web_findings(self) -> list[WebFinding]:
        """Convert evasion findings into unified WebFinding models for core NetSpecter reporting."""
        results: list[WebFinding] = []

        # 1. Unprotected Userland Hooks / Direct Syscall Bypass
        if self.detected_hooks or self.synthesized_syscalls:
            results.append(
                WebFinding(
                    id=f"EVASION-SYSCALL-{self.id[-4:].upper()}",
                    url=f"host://{self.target_hostname}",
                    endpoint="ntdll.dll!UserlandHookScan",
                    title="[DEFENSE EVASION] EDR Userland Hooks Evaded via Direct/Indirect Syscalls",
                    severity=RiskSeverity.HIGH,
                    cwe_id="CWE-693",
                    category="Defense Evasion",
                    description=(
                        f"Target host '{self.target_hostname}' is susceptible to userland hook bypass. "
                        f"Synthesized {len(self.synthesized_syscalls)} direct/indirect syscall stubs using "
                        "Hell's Gate / Halo's Gate mechanics, neutralizing API monitoring."
                    ),
                    impact=(
                        "Adversaries can execute unmonitored memory allocation, process injection, "
                        "and token manipulation without triggering userland sensor detection."
                    ),
                    remediation=(
                        "Enable Kernel ETW Threat Intelligence (ETW-TI) provider and enforce Kernel-mode "
                        "Call Stack Inspection / Lsass PPL (Protected Process Light)."
                    ),
                    owasp_tag="A05: Security Misconfiguration",
                )
            )

        # 2. AMSI / ETW Blinding Vulnerability
        if any(r.detection_avoidance_score >= 80.0 for r in self.amsi_etw_recipes):
            results.append(
                WebFinding(
                    id=f"EVASION-AMSI-{self.id[-4:].upper()}",
                    url=f"host://{self.target_hostname}",
                    endpoint="amsi.dll!AmsiScanBuffer",
                    title="[DEFENSE EVASION] In-Memory AMSI/ETW Telemetry Blinding Possible",
                    severity=RiskSeverity.CRITICAL,
                    cwe_id="CWE-388",
                    category="Defense Evasion",
                    description=(
                        "Host security telemetry can be neutralized in-memory via AmsiScanBuffer / "
                        "EtwEventWrite bytecode patching or hardware breakpoint manipulation."
                    ),
                    impact="Complete loss of script-based execution visibility (PowerShell, VBScript, JScript, Office Macros).",
                    remediation="Configure Windows Defender Application Control (WDAC) Constrained Language Mode (CLM) and enable ASR Rule 'Block executable content from email client and webmail'.",
                    owasp_tag="A05: Security Misconfiguration",
                )
            )

        # 3. LOLBAS Execution Vector Exposure
        vulnerable_lolbas = [
            v for v in self.tested_lolbas_vectors if v.evades_applocker or v.evades_defender_atp
        ]
        if vulnerable_lolbas:
            names = ", ".join(v.binary_name for v in vulnerable_lolbas[:4])
            results.append(
                WebFinding(
                    id=f"EVASION-LOLBAS-{self.id[-4:].upper()}",
                    url=f"host://{self.target_hostname}",
                    endpoint=f"C:\\Windows\\System32\\{vulnerable_lolbas[0].binary_name}",
                    title=f"[DEFENSE EVASION] LOLBAS Proxy Execution Allowed: {names}",
                    severity=RiskSeverity.HIGH,
                    cwe_id="CWE-284",
                    category="Defense Evasion",
                    description=(
                        f"Detected {len(vulnerable_lolbas)} signed Microsoft binaries usable as execution or ingress proxies "
                        f"({names}). These binaries evade standard AppLocker path rules."
                    ),
                    impact="Execution of unauthorized malicious binaries or scripts through trusted Microsoft signatures.",
                    remediation="Deploy strict AppLocker / WDAC Recommended Block Rules (MSFT LOLBAS Blocklist) and monitor command-line telemetry.",
                    owasp_tag="A01: Broken Access Control",
                )
            )

        return results
