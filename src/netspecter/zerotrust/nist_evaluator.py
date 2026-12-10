"""
NetSpecter NIST SP 800-207 Zero Trust Architecture Evaluator.
Audits enterprise security architecture against the 7 foundational NIST SP 800-207 tenets
and the 5 CISA Zero Trust Maturity Model (ZMM v2.0) pillars (Identity, Device, Network, Application, Data).
"""

from __future__ import annotations

import logging
from typing import Any

from netspecter.zerotrust.models import (
    ZtaControlCriterion,
    ZtaCriterionResult,
    ZtaMaturityLevel,
    ZtaPillar,
)

logger = logging.getLogger(__name__)


class NistZtaCatalog:
    """Standardized baseline of NIST SP 800-207 audit criteria."""

    @classmethod
    def get_all_criteria(cls) -> list[ZtaControlCriterion]:
        return [
            # Pillar 1: Identity
            ZtaControlCriterion(
                control_id="ZTA-ID-01",
                pillar=ZtaPillar.IDENTITY,
                title="Continuous Dynamic Authentication & Phishing-Resistant MFA",
                nist_tenet_ref="Tenet 6: Dynamic Authentication & Authorization",
                description="Enforces phishing-resistant MFA (FIDO2 / WebAuthn) with continuous session re-evaluation instead of static passwords.",
                evaluation_method="Inspect IdP policies (Azure AD / Okta / Keycloak) for FIDO2/WebAuthn enforcement and session risk policies.",
                remediation_guidance="Enforce FIDO2 security keys, eliminate SMS/OTP fallbacks, and enable continuous access evaluation (CAE).",
                required_maturity=ZtaMaturityLevel.ADVANCED,
            ),
            ZtaControlCriterion(
                control_id="ZTA-ID-02",
                pillar=ZtaPillar.IDENTITY,
                title="Just-In-Time (JIT) & Ephemeral Identity Entitlements",
                nist_tenet_ref="Tenet 3: Per-Session Resource Access",
                description="Grants administrative cloud and internal privileges on-demand with automated time-bound expiration (< 4 hours).",
                evaluation_method="Check for active permanent standing privileges vs JIT / PIM / PAM activation logs.",
                remediation_guidance="Deploy Azure PIM, AWS IAM Identity Center temporary permission sets, or HashiCorp Boundary JIT.",
                required_maturity=ZtaMaturityLevel.OPTIMAL,
            ),
            # Pillar 2: Device
            ZtaControlCriterion(
                control_id="ZTA-DEV-01",
                pillar=ZtaPillar.DEVICE,
                title="Continuous Device Health Attestation & TPM Hardware Identity",
                nist_tenet_ref="Tenet 5: Asset Posture Integrity Monitoring",
                description="Verifies endpoint compliance (TPM 2.0 attestation, BitLocker/FileVault, EDR sensor active) prior to granting resource access.",
                evaluation_method="Query MDM/EDR compliance signals (CrowdStrike Zero Trust Assessment, Microsoft Intune compliance state).",
                remediation_guidance="Configure Conditional Access to block non-compliant endpoints lacking active EDR or hardware TPM certificates.",
                required_maturity=ZtaMaturityLevel.ADVANCED,
            ),
            # Pillar 3: Network & Environment
            ZtaControlCriterion(
                control_id="ZTA-NET-01",
                pillar=ZtaPillar.NETWORK,
                title="Pervasive End-to-End Transport Encryption & Service mTLS",
                nist_tenet_ref="Tenet 2: Secure Communication Regardless of Location",
                description="Encrypts all communication internally and externally using TLS 1.3 or mutual TLS (mTLS) with SPIFFE/X.509 identities.",
                evaluation_method="Probe internal network interfaces for unencrypted HTTP, plaintext databases (MySQL/PostgreSQL), and permissive mesh mTLS.",
                remediation_guidance="Enforce Istio STRICT PeerAuthentication, mandate mTLS on internal service-to-service calls, and deprecate TLS < 1.2.",
                required_maturity=ZtaMaturityLevel.ADVANCED,
            ),
            ZtaControlCriterion(
                control_id="ZTA-NET-02",
                pillar=ZtaPillar.NETWORK,
                title="Software-Defined Microsegmentation & Blast Radius Minimization",
                nist_tenet_ref="Tenet 1: Resources as Services & Tenet 6: Strict Policy Enforcement",
                description="Segments internal networks at Layer 7 so workloads can only communicate with authorized upstream/downstream dependencies.",
                evaluation_method="Inspect Kubernetes NetworkPolicies, AWS VPC Security Groups, and lateral movement paths from perimeter nodes.",
                remediation_guidance="Implement default-deny Kubernetes NetworkPolicies and isolate critical databases into private Zero Trust enclaves.",
                required_maturity=ZtaMaturityLevel.OPTIMAL,
            ),
            # Pillar 4: Application & Workload
            ZtaControlCriterion(
                control_id="ZTA-APP-01",
                pillar=ZtaPillar.APPLICATION_WORKLOAD,
                title="Decoupled Policy Decision Point (PDP) & Policy Enforcement Point (PEP)",
                nist_tenet_ref="Tenet 6: Dynamic Authentication & Authorization Enforcement",
                description="Application microservices rely on an externalized PDP/PEP (Open Policy Agent, Envoy, Envoy ExtAuthz) for granular authorization.",
                evaluation_method="Verify if apps hardcode authorization logic or query a centralized OPA/Gatekeeper/Envoy PEP.",
                remediation_guidance="Deploy Open Policy Agent (OPA) sidecars and enforce Rego-based attribute-based access control (ABAC).",
                required_maturity=ZtaMaturityLevel.ADVANCED,
            ),
            ZtaControlCriterion(
                control_id="ZTA-APP-02",
                pillar=ZtaPillar.APPLICATION_WORKLOAD,
                title="Cryptographic Supply Chain & Workload Runtime Attestation",
                nist_tenet_ref="Tenet 5: Asset Integrity Monitoring",
                description="Enforces admission control requiring container images to possess verified Sigstore/Cosign signatures and SBOM attestations.",
                evaluation_method="Audit Kubernetes Admission Controllers (Kyverno / OPA Gatekeeper) for image signature enforcement.",
                remediation_guidance="Deploy Kyverno verifyImages policies requiring valid Cosign keys before container admission.",
                required_maturity=ZtaMaturityLevel.ADVANCED,
            ),
            # Pillar 5: Data
            ZtaControlCriterion(
                control_id="ZTA-DATA-01",
                pillar=ZtaPillar.DATA,
                title="Automated Data Classification & Granular Cryptographic Envelope Access",
                nist_tenet_ref="Tenet 1: Data Sources as Resources & Tenet 4: Dynamic Policy Access",
                description="Classifies all data at rest and requires cryptographic envelope keys (KMS) with dynamic per-query authorization.",
                evaluation_method="Audit databases and cloud object stores for KMS Customer Managed Keys (CMK) and column-level encryption.",
                remediation_guidance="Deploy AWS KMS / HashiCorp Vault transit secrets engine with dynamic token-based data decryption.",
                required_maturity=ZtaMaturityLevel.OPTIMAL,
            ),
            ZtaControlCriterion(
                control_id="ZTA-DATA-02",
                pillar=ZtaPillar.DATA,
                title="Continuous Telemetry, Logging & Behavioral Anomaly Auditing",
                nist_tenet_ref="Tenet 7: Continuous Telemetry & Posture Improvement",
                description="Streams comprehensive access, network flow, and identity telemetry to SIEM/XDR to continuously recalculate risk scores.",
                evaluation_method="Verify VPC flow logs, cloud audit trails (CloudTrail), and database query audit logging to SIEM.",
                remediation_guidance="Enable comprehensive VPC flow logging, enforce centralized SIEM ingestion, and configure behavioral UEBA alerts.",
                required_maturity=ZtaMaturityLevel.ADVANCED,
            ),
        ]


class NistZtaEvaluator:
    """Evaluates security configurations and observed posture against NIST SP 800-207."""

    @classmethod
    def evaluate_architecture(
        cls,
        observed_signals: dict[str, Any] | None = None,
    ) -> tuple[
        ZtaMaturityLevel, float, dict[str, float], dict[str, float], list[ZtaCriterionResult]
    ]:
        """
        Evaluates criteria and returns:
        (overall_maturity, overall_score, pillar_scores, tenet_coverage, criteria_results)
        """
        signals = observed_signals or {}
        criteria = NistZtaCatalog.get_all_criteria()
        results: list[ZtaCriterionResult] = []

        pillar_totals: dict[str, float] = {p.value: 0.0 for p in ZtaPillar}
        pillar_counts: dict[str, int] = {p.value: 0 for p in ZtaPillar}
        tenet_totals: dict[str, float] = {}
        tenet_counts: dict[str, int] = {}

        for c in criteria:
            # Check signals for control evidence
            cid = c.control_id
            is_passed = False
            level = ZtaMaturityLevel.TRADITIONAL
            score = 25.0
            evidence = (
                "No active Zero Trust controls verified; legacy perimeter assumptions detected."
            )
            gap = "Operating under implicit trust without dynamic context-aware policy enforcement."

            # Dynamic heuristics based on control and signals
            if cid == "ZTA-ID-01":
                has_fido = signals.get("has_fido2_mfa", False)
                has_mfa = signals.get("has_mfa", True)
                if has_fido:
                    is_passed, level, score = True, ZtaMaturityLevel.OPTIMAL, 100.0
                    evidence = "Phishing-resistant FIDO2 WebAuthn keys enforced on all user authentications."
                    gap = "None. Identity authentication meets highest federal Zero Trust requirements."
                elif has_mfa:
                    is_passed, level, score = True, ZtaMaturityLevel.INITIAL, 60.0
                    evidence = "Standard app-based TOTP/SMS MFA enabled; susceptible to adversary-in-the-middle (AiTM) proxying."
                    gap = "SMS and OTP MFA can be intercepted by reverse-proxy phishing kits (Evilginx)."
                else:
                    evidence = "Single-factor static passwords permitted on internal endpoints."
                    gap = "Critical failure: Lack of mandatory multi-factor authentication."

            elif cid == "ZTA-ID-02":
                has_jit = signals.get("has_jit_access", False)
                if has_jit:
                    is_passed, level, score = True, ZtaMaturityLevel.OPTIMAL, 95.0
                    evidence = "Privileged Access Management (PIM/PAM) enforces 2-hour JIT access."
                    gap = "None. Standing privileges successfully eliminated."
                else:
                    is_passed, level, score = False, ZtaMaturityLevel.TRADITIONAL, 20.0
                    evidence = "Permanent standing administrator accounts observed across cloud and directory."
                    gap = (
                        "Permanent admin rights increase attacker blast radius if credentials leak."
                    )

            elif cid == "ZTA-DEV-01":
                has_tpm = signals.get("has_tpm_attestation", False)
                has_edr = signals.get("has_edr_sensor", True)
                if has_tpm and has_edr:
                    is_passed, level, score = True, ZtaMaturityLevel.ADVANCED, 90.0
                    evidence = "Hardware TPM 2.0 attestation and EDR health telemetry gates all network access."
                    gap = "None."
                elif has_edr:
                    is_passed, level, score = True, ZtaMaturityLevel.INITIAL, 55.0
                    evidence = "EDR installed on endpoints, but hardware TPM device attestation not enforced."
                    gap = "Unmanaged or compromised client devices could spoof identity headers."
                else:
                    evidence = (
                        "Unmonitored BYOD devices access internal resources without health checks."
                    )
                    gap = "No endpoint integrity posture validation prior to access grant."

            elif cid == "ZTA-NET-01":
                mesh_mtls = signals.get("service_mesh_mtls", "PERMISSIVE")
                has_tls = signals.get("tls_enforced", True)
                if mesh_mtls == "STRICT":
                    is_passed, level, score = True, ZtaMaturityLevel.OPTIMAL, 100.0
                    evidence = "Pervasive STRICT mTLS enforced cluster-wide via Istio/Envoy with SPIFFE IDs."
                    gap = "None. Internal communication is completely immune to plaintext interception."
                elif has_tls:
                    is_passed, level, score = False, ZtaMaturityLevel.INITIAL, 40.0
                    evidence = "TLS enabled at perimeter ingress, but internal service mesh operates in PERMISSIVE mode."
                    gap = "Permissive mTLS allows unauthenticated plaintext lateral traffic inside the cluster."
                else:
                    evidence = "Internal microservices communicate over unencrypted HTTP/TCP."
                    gap = "Total violation of NIST SP 800-207 Tenet 2."

            elif cid == "ZTA-NET-02":
                has_microseg = signals.get("has_microsegmentation", False)
                netpol_count = signals.get("network_policies_count", 0)
                if has_microseg and netpol_count > 5:
                    is_passed, level, score = True, ZtaMaturityLevel.OPTIMAL, 95.0
                    evidence = f"Layer 7 microsegmentation active with {netpol_count} default-deny NetworkPolicies."
                    gap = "None. Workloads are strictly isolated to explicit dependency graphs."
                elif netpol_count > 0:
                    is_passed, level, score = True, ZtaMaturityLevel.INITIAL, 50.0
                    evidence = "Partial network policies present; some broad inter-namespace ingress allowed."
                    gap = "Incomplete microsegmentation leaves lateral bridges into core subnets."
                else:
                    evidence = "Flat, unsegmented internal network. Compromised pods can ping all internal subnets."
                    gap = "Zero microsegmentation: blast radius of any compromised node encompasses entire cluster."

            elif cid == "ZTA-APP-01":
                has_pep = signals.get("has_decoupled_pep", False)
                if has_pep:
                    is_passed, level, score = True, ZtaMaturityLevel.ADVANCED, 90.0
                    evidence = "Decoupled Open Policy Agent (OPA) PEP inspects all API requests at ingress."
                    gap = "None."
                else:
                    is_passed, level, score = False, ZtaMaturityLevel.TRADITIONAL, 30.0
                    evidence = "Authorization logic embedded inside legacy code without centralized PEP governance."
                    gap = "Inconsistent, decentralized authorization rules prone to BFLA/BOLA bypasses."

            elif cid == "ZTA-APP-02":
                has_signed_imgs = signals.get("has_signed_images", False)
                if has_signed_imgs:
                    is_passed, level, score = True, ZtaMaturityLevel.ADVANCED, 85.0
                    evidence = "Kyverno admission controller requires cryptographic Cosign container signatures."
                    gap = "None."
                else:
                    is_passed, level, score = False, ZtaMaturityLevel.INITIAL, 35.0
                    evidence = "Admission controller allows unsigned third-party images from public registries."
                    gap = "Supply chain risk: Malicious images can run without cryptographic provenance."

            elif cid == "ZTA-DATA-01":
                has_cmk = signals.get("has_customer_kms", True)
                if has_cmk:
                    is_passed, level, score = True, ZtaMaturityLevel.ADVANCED, 80.0
                    evidence = "Cloud object stores and databases encrypted with KMS Customer Managed Keys (CMK)."
                    gap = "Dynamic field-level encryption not yet implemented on all PII columns."
                else:
                    is_passed, level, score = False, ZtaMaturityLevel.TRADITIONAL, 25.0
                    evidence = (
                        "Default cloud provider encryption used without customer key segregation."
                    )
                    gap = "Lacks zero trust cryptographic data separation."

            elif cid == "ZTA-DATA-02":
                has_siem = signals.get("has_siem_telemetry", True)
                if has_siem:
                    is_passed, level, score = True, ZtaMaturityLevel.ADVANCED, 85.0
                    evidence = "Centralized SIEM/XDR captures audit logs, VPC flows, and API gateway requests."
                    gap = "Automated real-time SOAR playbook containment can be expanded."
                else:
                    is_passed, level, score = False, ZtaMaturityLevel.TRADITIONAL, 20.0
                    evidence = "Logging disabled or stored in siloed local files without central aggregation."
                    gap = "Security operations blind to internal lateral movement."

            res = ZtaCriterionResult(
                control_id=cid,
                pillar=c.pillar,
                title=c.title,
                nist_tenet_ref=c.nist_tenet_ref,
                passed=is_passed,
                observed_level=level,
                score=score,
                evidence=evidence,
                gap_details=gap,
                remediation_guidance=c.remediation_guidance,
            )
            results.append(res)

            # Accumulate scores
            p_val = c.pillar.value
            pillar_totals[p_val] += score
            pillar_counts[p_val] += 1

            tenet_name = c.nist_tenet_ref.split(":")[0].strip()
            tenet_totals[tenet_name] = tenet_totals.get(tenet_name, 0.0) + score
            tenet_counts[tenet_name] = tenet_counts.get(tenet_name, 0) + 1

        # Calculate averages
        pillar_scores: dict[str, float] = {}
        for p_k, p_tot in pillar_totals.items():
            cnt = pillar_counts.get(p_k, 1)
            pillar_scores[p_k] = round(p_tot / cnt, 1)

        tenet_scores: dict[str, float] = {}
        for t_k, t_tot in tenet_totals.items():
            cnt = tenet_counts.get(t_k, 1)
            tenet_scores[t_k] = round(t_tot / cnt, 1)

        overall_score = round(sum(r.score for r in results) / len(results), 1) if results else 0.0

        if overall_score >= 85.0:
            overall_maturity = ZtaMaturityLevel.OPTIMAL
        elif overall_score >= 70.0:
            overall_maturity = ZtaMaturityLevel.ADVANCED
        elif overall_score >= 50.0:
            overall_maturity = ZtaMaturityLevel.INITIAL
        else:
            overall_maturity = ZtaMaturityLevel.TRADITIONAL

        return overall_maturity, overall_score, pillar_scores, tenet_scores, results
