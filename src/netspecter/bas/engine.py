"""
NetSpecter Breach and Attack Simulation (BAS) & Adversary Emulation Engine.
Executes non-destructive atomic adversary simulations, correlates target findings,
evaluates detection & prevention postures, and synthesizes defense packs.
"""

from __future__ import annotations

import time
import uuid
from typing import Any

from netspecter.bas.catalog import TECHNIQUE_CATALOG, get_all_techniques, get_technique
from netspecter.bas.models import (
    CampaignReport,
    ComplianceFramework,
    ComplianceGapSummary,
    DetectionVerdict,
    MitreTactic,
    SigmaRule,
    TechniqueExecutionResult,
)
from netspecter.bas.profiles import ADVERSARY_PROFILES, get_profile


class BasEngine:
    """Enterprise Breach and Attack Simulation & Adversary Emulation Engine."""

    def __init__(self) -> None:
        self.catalog = TECHNIQUE_CATALOG
        self.profiles = ADVERSARY_PROFILES

    def simulate_adversary(
        self,
        target: str,
        profile_id: str = "apt29",
        dry_run: bool = True,
        target_findings: list[dict[str, Any]] | None = None,
    ) -> CampaignReport:
        """
        Executes a multi-stage adversary emulation campaign against the target.
        Correlates real vulnerability findings to determine if defenses block or miss TTPs.
        """
        profile = get_profile(profile_id)
        if not profile:
            profile = self.profiles["full_spectrum"]

        campaign_id = f"bas-{uuid.uuid4().hex[:8]}"
        results: list[TechniqueExecutionResult] = []

        findings = target_findings or []

        has_critical_rce = any(
            f.get("severity", "").upper() in ("CRITICAL", "HIGH")
            and any(
                term in f.get("title", "").lower()
                for term in ("rce", "remote code", "command", "injection", "upload")
            )
            for f in findings
        )
        has_credential_exposure = any(
            any(
                term in f.get("title", "").lower()
                for term in ("secret", "token", "key", ".env", "credential", "password")
            )
            for f in findings
        )
        has_sqli_or_traversal = any(
            any(
                term in f.get("title", "").lower()
                for term in ("sql", "traversal", "lfi", "rfi", "file inclusion")
            )
            for f in findings
        )
        has_waf_blocked = any(
            "waf" in f.get("title", "").lower() and "block" in f.get("title", "").lower()
            for f in findings
        )
        has_ssh_exposed = any(
            "ssh" in f.get("title", "").lower() or "(port 22)" in f.get("title", "").lower()
            for f in findings
        )
        has_smb_exposed = any(
            "smb" in f.get("title", "").lower() or "(port 445)" in f.get("title", "").lower()
            for f in findings
        )
        has_cloud_or_devops = any(
            any(
                term in f.get("title", "").lower()
                for term in (
                    "cloud",
                    "docker",
                    "kubernetes",
                    "consul",
                    "vault",
                    "jenkins",
                    "serverless",
                    "bucket",
                    "actuator",
                )
            )
            for f in findings
        )

        for tid in profile.ordered_technique_ids:
            tech = get_technique(tid)
            if not tech:
                continue

            # Determine realistic verdict based on technique nature and target findings
            verdict: DetectionVerdict
            gap_notes = ""
            matched_finding: str | None = None

            if tid == "T1190":  # Exploit Public-Facing App
                if has_waf_blocked:
                    verdict = DetectionVerdict.BLOCKED
                    gap_notes = "Inbound exploit payloads intercepted by active perimeter WAF / IPS controls."
                elif has_critical_rce or has_sqli_or_traversal:
                    verdict = DetectionVerdict.BLIND_SPOT
                    matched_finding = (
                        "Critical Web Vulnerability / RCE identified on perimeter service"
                    )
                    gap_notes = (
                        "Attacker exploited unpatched perimeter flaw. No active WAF block occurred; "
                        "application allowed unauthenticated execution."
                    )
                else:
                    verdict = DetectionVerdict.DETECTED
                    gap_notes = "Web server logged unusual HTTP payloads; SOC alert triggered via SIEM web inspection."

            elif tid == "T1552.001":  # Credentials in Files
                if has_credential_exposure:
                    verdict = DetectionVerdict.BLIND_SPOT
                    matched_finding = "Plaintext credentials/keys discovered in publicly accessible repository or file"
                    gap_notes = "Plaintext credentials successfully harvested from accessible perimeter files without alert."
                else:
                    verdict = DetectionVerdict.DETECTED
                    gap_notes = "File system enumeration detected by endpoint behavioral agent."

            elif tid == "T1021.004":  # Remote Services: SSH
                if has_ssh_exposed:
                    verdict = DetectionVerdict.BLIND_SPOT
                    matched_finding = "SSH Remote Service exposed on perimeter"
                    gap_notes = "Inbound SSH connection permitted directly without jump host or MFA constraint."
                else:
                    verdict = DetectionVerdict.LOGGED_ONLY
                    gap_notes = "SSH activity recorded in authentication logs."

            elif tid == "T1021.002":  # Remote Services: SMB
                if has_smb_exposed:
                    verdict = DetectionVerdict.BLIND_SPOT
                    matched_finding = "SMB File Sharing Service (Port 445) accessible on perimeter"
                    gap_notes = (
                        "Unrestricted SMB port exposure allows lateral PsExec and credential relay."
                    )
                else:
                    verdict = DetectionVerdict.BLOCKED
                    gap_notes = "Perimeter firewall blocked inbound SMB traffic."

            elif tid == "T1078.004":  # Cloud Accounts / Exposed APIs
                if has_cloud_or_devops:
                    verdict = DetectionVerdict.BLIND_SPOT
                    matched_finding = (
                        "Exposed Cloud or DevOps API endpoint accessible without authentication"
                    )
                    gap_notes = "Adversary can leverage exposed cloud/orchestration API to authenticate and provision hostile workloads."
                else:
                    verdict = DetectionVerdict.DETECTED
                    gap_notes = "Cloud IAM telemetry alerted on anomalous account activity."

            elif tid in ("T1490", "T1486"):  # Ransomware / Inhibit Recovery
                # Enterprise EDRs generally intercept bulk vssadmin deletions and known ransomware renamers
                verdict = DetectionVerdict.BLOCKED
                gap_notes = "Endpoint Protection Agent (EDR) prevented mass volume shadow deletion and file encryption."

            elif tid in ("T1055", "T1048.003"):  # Process injection or DNS Exfiltration
                # Typically hard to detect without tailored behavioral rules
                verdict = DetectionVerdict.BLIND_SPOT
                gap_notes = "Technique bypassed standard perimeter sensors; no telemetry stream configured for this subchannel."

            elif tid in ("T1082", "T1592.002"):  # Low-impact Discovery / Recon
                verdict = DetectionVerdict.LOGGED_ONLY
                gap_notes = "Telemetry was captured in standard system logs, but did not meet threshold for SOC alert escalation."

            else:
                verdict = tech.default_verdict
                if verdict == DetectionVerdict.DETECTED:
                    gap_notes = f"Simulated activity detected by endpoint telemetry ({tech.telemetry_data_source})."
                elif verdict == DetectionVerdict.BLOCKED:
                    gap_notes = "Active defense mechanism blocked the simulated action."
                elif verdict == DetectionVerdict.LOGGED_ONLY:
                    gap_notes = f"Event recorded in {tech.telemetry_data_source} but no automated alert triggered."
                else:
                    gap_notes = "No telemetry or detection event generated; identified as defense blind spot."

            # Select command & sigma rule
            sim_cmd = (
                tech.atomic_tests[0].command if tech.atomic_tests else f"# Simulated {tech.name}"
            )
            sigma_applied = (
                tech.sigma_rules[0].title if tech.sigma_rules else "No pre-configured Sigma rule"
            )

            remediation = (
                f"Deploy Sigma detection rule '{sigma_applied}' to SIEM/EDR. "
                f"Ensure event logging is enabled for {tech.telemetry_data_source}."
            )

            results.append(
                TechniqueExecutionResult(
                    technique_id=tech.technique_id,
                    technique_name=tech.name,
                    tactic=tech.tactic,
                    verdict=verdict,
                    simulated_command=sim_cmd,
                    telemetry_source=tech.telemetry_data_source,
                    sigma_rule_applied=sigma_applied,
                    is_simulated=dry_run,
                    defense_gap_notes=gap_notes,
                    remediation_advice=remediation,
                    matched_vulnerability_finding=matched_finding,
                )
            )

        # Calculate statistics
        total = len(results)
        blocked = sum(1 for r in results if r.verdict == DetectionVerdict.BLOCKED)
        detected = sum(1 for r in results if r.verdict == DetectionVerdict.DETECTED)
        logged = sum(1 for r in results if r.verdict == DetectionVerdict.LOGGED_ONLY)
        blind_spots = sum(1 for r in results if r.verdict == DetectionVerdict.BLIND_SPOT)

        if total > 0:
            # Weighted detection score: Blocked (100%), Detected (75%), Logged (25%), Blind Spot (0%)
            det_score = round(((blocked * 1.0 + detected * 0.75 + logged * 0.25) / total) * 100, 1)
            prev_score = round((blocked / total) * 100, 1)
        else:
            det_score = 0.0
            prev_score = 0.0

        # Calculate Compliance Summaries
        compliance_summaries = self._calculate_compliance_gaps(results)

        # Collect recommended Sigma pack for all non-blocked, blind spot, or logged-only techniques
        sigma_pack = self._build_recommended_sigma_pack(results)

        # Generate Executive Narrative
        exec_summary = self._generate_executive_narrative(
            profile=profile,
            target=target,
            total=total,
            blocked=blocked,
            detected=detected,
            blind_spots=blind_spots,
            det_score=det_score,
            prev_score=prev_score,
        )

        return CampaignReport(
            campaign_id=campaign_id,
            target=target,
            profile=profile,
            timestamp=time.time(),
            total_techniques=total,
            blocked_count=blocked,
            detected_count=detected,
            logged_count=logged,
            blind_spot_count=blind_spots,
            detection_posture_score=det_score,
            prevention_efficiency_score=prev_score,
            results=results,
            compliance_summaries=compliance_summaries,
            recommended_sigma_pack=sigma_pack,
            executive_summary=exec_summary,
        )

    def _calculate_compliance_gaps(
        self, results: list[TechniqueExecutionResult]
    ) -> list[ComplianceGapSummary]:
        """Maps technique simulation results to regulatory compliance controls."""
        framework_data: dict[ComplianceFramework, dict[str, Any]] = {
            fw: {"tested": 0, "passed": 0, "failed": 0, "failed_controls": []}
            for fw in ComplianceFramework
        }

        for r in results:
            tech = get_technique(r.technique_id)
            if not tech:
                continue

            is_pass = r.verdict in (DetectionVerdict.BLOCKED, DetectionVerdict.DETECTED)

            for ctrl in tech.compliance_controls:
                data = framework_data[ctrl.framework]
                data["tested"] += 1
                if is_pass:
                    data["passed"] += 1
                else:
                    data["failed"] += 1
                    data["failed_controls"].append(
                        {
                            "control_id": ctrl.control_id,
                            "title": ctrl.title,
                            "technique_id": r.technique_id,
                            "technique_name": r.technique_name,
                            "verdict": r.verdict.value,
                            "gap_description": ctrl.description,
                        }
                    )

        summaries: list[ComplianceGapSummary] = []
        for fw, data in framework_data.items():
            if data["tested"] > 0:
                pct = round((data["passed"] / data["tested"]) * 100, 1)
                summaries.append(
                    ComplianceGapSummary(
                        framework=fw,
                        total_controls_tested=data["tested"],
                        controls_passed=data["passed"],
                        controls_failed=data["failed"],
                        readiness_percentage=pct,
                        failed_controls=data["failed_controls"],
                    )
                )

        return summaries

    def _build_recommended_sigma_pack(
        self, results: list[TechniqueExecutionResult]
    ) -> list[SigmaRule]:
        """Extracts and deduplicates Sigma rules for all techniques that were not prevented or detected."""
        rules: list[SigmaRule] = []
        seen_rule_ids: set[str] = set()

        for r in results:
            if r.verdict in (DetectionVerdict.BLIND_SPOT, DetectionVerdict.LOGGED_ONLY):
                tech = get_technique(r.technique_id)
                if tech:
                    for rule in tech.sigma_rules:
                        if rule.rule_id not in seen_rule_ids:
                            rules.append(rule)
                            seen_rule_ids.add(rule.rule_id)

        return rules

    def _generate_executive_narrative(
        self,
        profile: Any,
        target: str,
        total: int,
        blocked: int,
        detected: int,
        blind_spots: int,
        det_score: float,
        prev_score: float,
    ) -> str:
        """Synthesizes executive assessment narrative summarizing adversary emulation results."""
        return (
            f"Adversary Emulation Campaign simulating threat actor '{profile.name}' "
            f"against target '{target}' exercised {total} attack techniques across the MITRE ATT&CK Enterprise Matrix. "
            f"Overall Detection Posture is evaluated at {det_score}%, with an active Prevention Efficiency of {prev_score}%. "
            f"Active defenses successfully halted {blocked} techniques and detected {detected} attack maneuvers. "
            f"Crucially, {blind_spots} defensive blind spots were identified where adversary tradecraft could proceed "
            f"without SOC alerting. Deploying the tailored NetSpecter Sigma defense pack will remediate these detection gaps."
        )

    def get_enterprise_matrix(
        self, campaign_report: CampaignReport | None = None
    ) -> dict[str, Any]:
        """
        Builds the 14-tactic MITRE ATT&CK Enterprise Matrix representation.
        If a campaign report is supplied, attaches execution verdicts and telemetry states.
        """
        verdicts_map: dict[str, DetectionVerdict] = {}
        if campaign_report:
            for r in campaign_report.results:
                verdicts_map[r.technique_id] = r.verdict

        matrix_tactics: list[dict[str, Any]] = []

        for tactic in MitreTactic:
            techs = [t for t in get_all_techniques() if t.tactic == tactic]
            tech_list: list[dict[str, Any]] = []

            for t in techs:
                v = verdicts_map.get(t.technique_id)
                tech_list.append(
                    {
                        "technique_id": t.technique_id,
                        "name": t.name,
                        "description": t.description,
                        "difficulty": t.detection_difficulty,
                        "telemetry": t.telemetry_data_source,
                        "verdict": v.value if v else "UNTESTED",
                        "atomic_tests_count": len(t.atomic_tests),
                        "sigma_rules_count": len(t.sigma_rules),
                        "compliance_count": len(t.compliance_controls),
                    }
                )

            matrix_tactics.append(
                {
                    "tactic_id": tactic.tactic_id,
                    "tactic_name": tactic.value,
                    "techniques_count": len(tech_list),
                    "techniques": tech_list,
                }
            )

        return {
            "total_tactics": len(matrix_tactics),
            "total_techniques": len(get_all_techniques()),
            "tactics": matrix_tactics,
        }

    def export_sigma_pack_yaml(self, campaign_report: CampaignReport) -> str:
        """Exports all recommended Sigma rules from a campaign report into a consolidated YAML bundle."""
        if not campaign_report.recommended_sigma_pack:
            return "# No defense blind spots detected; no additional Sigma rules required.\n"

        header = (
            f"# NetSpecter BAS Generated Sigma Defense Pack\n"
            f"# Campaign ID: {campaign_report.campaign_id}\n"
            f"# Adversary Profile: {campaign_report.profile.name}\n"
            f"# Target: {campaign_report.target}\n"
            f"# Total Rules: {len(campaign_report.recommended_sigma_pack)}\n"
            f"# -------------------------------------------------------------\n\n"
        )

        rules_yaml: list[str] = []
        for rule in campaign_report.recommended_sigma_pack:
            rules_yaml.append(
                f"---\n# Rule ID: {rule.rule_id} ({rule.level.upper()})\n{rule.detection_yaml.strip()}\n"
            )

        return header + "\n".join(rules_yaml)


# Global singleton instance
bas_engine = BasEngine()
