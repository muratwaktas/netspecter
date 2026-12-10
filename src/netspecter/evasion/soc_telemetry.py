"""
NetSpecter EDR Telemetry & Visibility Evaluator.
Assesses evasion probability across major enterprise EDR vendors:
CrowdStrike Falcon, Microsoft Defender for Endpoint (MDE), SentinelOne Singularity, and Cortex XDR.
Correlates kernel callbacks, userland hooking, ETW-TI, and memory inspection.
"""

from __future__ import annotations

from netspecter.evasion.models import EdrTelemetryAssessment, EdrVendor


class EdrTelemetryEvaluator:
    """Evaluates offensive evasion techniques against enterprise EDR detection capabilities."""

    @classmethod
    def evaluate_vendor(
        cls,
        vendor: EdrVendor,
        uses_indirect_syscalls: bool = True,
        uses_unhooking: bool = True,
        uses_amsi_bypass: bool = True,
        uses_early_bird_apc: bool = True,
    ) -> EdrTelemetryAssessment:
        """Calculates evasion probability and telemetry blind spots for a specific EDR vendor."""
        # Baseline capability metrics for each vendor
        if vendor == EdrVendor.CROWDSTRIKE_FALCON:
            kernel_cb = 92.0
            hook_dep = 65.0  # CS relies heavily on csagent.dll for API monitoring
            etw_ti = 75.0
            amsi_eff = 85.0
            blind_spots = [
                "Indirect syscalls bypass CS userland hooks and call stack RIP inspection",
                "Perun's Fart or KnownDlls unhooking purges csagent.dll trampolines",
                "Hardware Breakpoint AMSI bypass avoids memory scan detection",
            ]
            hardening = [
                "Enable CrowdStrike Enhanced Sensor Visibility & Script-Based Execution Monitoring",
                "Deploy Falcon Identity Protection to detect abnormal token manipulation",
                "Ensure Kernel Sensor Call Stack analysis is configured in aggressive mode",
            ]

        elif vendor == EdrVendor.MICROSOFT_DEFENDER_FOR_ENDPOINT:
            kernel_cb = 88.0
            hook_dep = 45.0  # MDE relies more heavily on Kernel ETW-TI
            etw_ti = 95.0
            amsi_eff = 95.0
            blind_spots = [
                "EtwEventWrite userland patching blinds MDE user-mode script telemetry",
                "Transacted Hollowing (TxF) evades static and disk signature scanners",
                "Signed LOLBAS proxies (Certutil, Mshta, Regsvr32) bypass standard path blocks",
            ]
            hardening = [
                "Enable Attack Surface Reduction (ASR) rule: 'Block Win32 API calls from Office macro'",
                "Enable ASR rule: 'Block process creations originating from PSExec and WMI commands'",
                "Turn on Defender Application Control (WDAC) Constrained Language Mode",
            ]

        elif vendor == EdrVendor.SENTINELONE_SINGULARITY:
            kernel_cb = 90.0
            hook_dep = 70.0
            etw_ti = 80.0
            amsi_eff = 88.0
            blind_spots = [
                "Early Bird APC injection executes prior to SentinelOne agent DLL injection",
                "Module Stomping inside signed Windows DLLs hides unbacked code memory",
            ]
            hardening = [
                "Set SentinelOne Policy to 'Protect' with Deep File Inspection (DFI) enabled",
                "Configure Anti-Tamper and Script Center active enforcement",
            ]

        else:  # Generic EDR / Cortex / Carbon Black
            kernel_cb = 80.0
            hook_dep = 75.0
            etw_ti = 70.0
            amsi_eff = 78.0
            blind_spots = [
                "Direct syscalls completely neutralize userland API hook monitoring",
                "LOLBAS proxies execute untrusted code through trusted Microsoft signatures",
            ]
            hardening = [
                "Configure centralized Sysmon logging with SwiftOnSecurity configuration",
                "Deploy WDAC Recommended Driver and Binary Block Rules",
            ]

        # Calculate evasion probability:
        # High reliance on userland hooks + userland unhooking/syscalls = HIGH EVASION
        evasion_prob = 15.0  # Base evasion floor

        if uses_indirect_syscalls:
            evasion_prob += hook_dep * 0.45
        if uses_unhooking:
            evasion_prob += hook_dep * 0.25
        if uses_amsi_bypass:
            evasion_prob += amsi_eff * 0.15
        if uses_early_bird_apc:
            evasion_prob += 12.0

        # Bound probability between 5.0 and 97.5%
        evasion_prob = max(5.0, min(97.5, evasion_prob))

        return EdrTelemetryAssessment(
            vendor=vendor,
            kernel_callback_visibility=kernel_cb,
            userland_hooking_dependency=hook_dep,
            etw_ti_telemetry_reliance=etw_ti,
            amsi_inspection_effectiveness=amsi_eff,
            overall_evasion_probability=round(evasion_prob, 1),
            blind_spots=blind_spots,
            hardening_recommendations=hardening,
        )

    def evaluate_all(
        self,
        uses_indirect_syscalls: bool = True,
        uses_unhooking: bool = True,
        uses_amsi_bypass: bool = True,
        uses_early_bird_apc: bool = True,
    ) -> list[EdrTelemetryAssessment]:
        """Evaluates across all supported enterprise EDR vendors."""
        vendors = [
            EdrVendor.MICROSOFT_DEFENDER_FOR_ENDPOINT,
            EdrVendor.CROWDSTRIKE_FALCON,
            EdrVendor.SENTINELONE_SINGULARITY,
            EdrVendor.PALO_ALTO_CORTEX_XDR,
        ]
        return [
            self.evaluate_vendor(
                vendor=v,
                uses_indirect_syscalls=uses_indirect_syscalls,
                uses_unhooking=uses_unhooking,
                uses_amsi_bypass=uses_amsi_bypass,
                uses_early_bird_apc=uses_early_bird_apc,
            )
            for v in vendors
        ]
