"""
Comprehensive Test Suite for NIST SP 800-207 Zero Trust Architecture (ZTA) & Microsegmentation Suite.
Tests NIST tenets evaluation, CISA 5 pillars, microsegmentation blast radius simulations,
service mesh policy audits, CLI commands, and dashboard REST API routes.
"""

from __future__ import annotations

from starlette.testclient import TestClient
from typer.testing import CliRunner

from netspecter.cli.main import app as cli_app
from netspecter.core.models import NetSpecterReport
from netspecter.dashboard.app import create_app
from netspecter.zerotrust import (
    BlastRadiusEngine,
    NistZtaCatalog,
    NistZtaEvaluator,
    WorkloadNode,
    ZeroTrustPolicyAuditor,
    ZeroTrustReport,
    ZeroTrustSpecterEngine,
    ZtaMaturityLevel,
    ZtaPillar,
)

runner = CliRunner()


# -----------------------------------------------------------------------------
# 1. Models & Enums Tests
# -----------------------------------------------------------------------------


def test_zerotrust_models_and_enums() -> None:
    assert ZtaPillar.IDENTITY == "Identity"
    assert ZtaPillar.NETWORK == "Network & Environment"
    assert ZtaPillar.DATA == "Data"

    assert ZtaMaturityLevel.TRADITIONAL == "TRADITIONAL"
    assert ZtaMaturityLevel.OPTIMAL == "OPTIMAL"

    node = WorkloadNode(
        workload_id="node-test",
        name="test-service",
        network_zone="Internal",
        ip_address="10.0.0.1",
        is_crown_jewel=True,
    )
    assert node.is_crown_jewel is True
    assert node.pep_enforced is False


# -----------------------------------------------------------------------------
# 2. NIST SP 800-207 Evaluator Tests
# -----------------------------------------------------------------------------


def test_nist_zta_catalog_criteria() -> None:
    criteria = NistZtaCatalog.get_all_criteria()
    assert len(criteria) >= 9

    # Verify all 5 CISA pillars are represented
    pillars_covered = {c.pillar for c in criteria}
    assert len(pillars_covered) == 5


def test_nist_evaluator_optimal_posture() -> None:
    optimal_signals = {
        "has_fido2_mfa": True,
        "has_jit_access": True,
        "has_tpm_attestation": True,
        "has_edr_sensor": True,
        "service_mesh_mtls": "STRICT",
        "has_microsegmentation": True,
        "network_policies_count": 10,
        "has_decoupled_pep": True,
        "has_signed_images": True,
        "has_customer_kms": True,
        "has_siem_telemetry": True,
    }

    maturity, score, pillar_scores, tenet_scores, results = NistZtaEvaluator.evaluate_architecture(
        optimal_signals
    )

    assert maturity in (ZtaMaturityLevel.OPTIMAL, ZtaMaturityLevel.ADVANCED)
    assert score >= 85.0
    assert pillar_scores[ZtaPillar.IDENTITY.value] >= 90.0
    assert pillar_scores[ZtaPillar.NETWORK.value] >= 90.0
    assert all(r.passed for r in results)


def test_nist_evaluator_traditional_posture() -> None:
    traditional_signals = {
        "has_fido2_mfa": False,
        "has_mfa": False,
        "has_jit_access": False,
        "has_tpm_attestation": False,
        "has_edr_sensor": False,
        "service_mesh_mtls": "DISABLED",
        "tls_enforced": False,
        "has_microsegmentation": False,
        "network_policies_count": 0,
        "has_decoupled_pep": False,
        "has_signed_images": False,
        "has_customer_kms": False,
        "has_siem_telemetry": False,
    }

    maturity, score, pillar_scores, tenet_scores, results = NistZtaEvaluator.evaluate_architecture(
        traditional_signals
    )

    assert maturity == ZtaMaturityLevel.TRADITIONAL
    assert score < 40.0
    assert any(not r.passed for r in results)


# -----------------------------------------------------------------------------
# 3. Microsegmentation Blast Radius Simulation Tests
# -----------------------------------------------------------------------------


def test_blast_radius_simulation_unsegmented() -> None:
    analysis = BlastRadiusEngine.analyze_blast_radius(entrypoint_id="workload-web-frontend")

    assert analysis.total_network_workloads >= 8
    assert analysis.total_reachable_workloads > 1
    assert analysis.blast_radius_index >= 0.40
    assert analysis.containment_verdict in ("HIGH_BLAST_RISK", "UNCONTAINED_FLAT_NETWORK")
    assert len(analysis.crown_jewels_compromised) >= 1
    assert len(analysis.lateral_paths) > 0


def test_blast_radius_strict_pep_enforcement() -> None:
    # When PEP and mTLS are strictly enforced, lateral traversal to secure nodes is blocked
    analysis = BlastRadiusEngine.analyze_blast_radius(
        entrypoint_id="workload-web-frontend",
        enforce_pep_strictly=True,
    )
    # Payment vault has pep_enforced=True and has_mtls=True, so it should not be breached
    assert "pci-payment-vault" not in analysis.crown_jewels_compromised


# -----------------------------------------------------------------------------
# 4. Zero Trust Policy Auditor & YAML Generator Tests
# -----------------------------------------------------------------------------


def test_policy_auditor_service_mesh() -> None:
    # Permissive by default
    audit_default = ZeroTrustPolicyAuditor.audit_service_mesh()
    assert audit_default.mtls_mode == "PERMISSIVE"
    assert audit_default.has_default_deny_auth is False
    assert len(audit_default.flaws_detected) >= 1

    # Strict mesh manifest
    strict_manifest = (
        "apiVersion: security.istio.io/v1beta1\n"
        "kind: PeerAuthentication\n"
        "spec:\n"
        "  mtls:\n"
        "    mode: STRICT\n"
        "---\n"
        "apiVersion: security.istio.io/v1beta1\n"
        "kind: AuthorizationPolicy\n"
        "spec:\n"
        "  action: DENY\n"
    )
    audit_strict = ZeroTrustPolicyAuditor.audit_service_mesh(raw_manifests=strict_manifest)
    assert audit_strict.mtls_mode == "STRICT"
    assert audit_strict.has_default_deny_auth is True


def test_policy_auditor_yaml_generators() -> None:
    strict_yaml = ZeroTrustPolicyAuditor.generate_istio_strict_mtls_yaml(namespace="secure-zone")
    assert "mode: STRICT" in strict_yaml
    assert "namespace: secure-zone" in strict_yaml

    deny_yaml = ZeroTrustPolicyAuditor.generate_istio_default_deny_auth_yaml(
        namespace="secure-zone"
    )
    assert "global-default-deny" in deny_yaml

    netpol_yaml = ZeroTrustPolicyAuditor.generate_k8s_zero_trust_networkpolicy_yaml(
        service_name="customer-db",
        allowed_app="backend-api",
        namespace="secure-zone",
        port=5432,
    )
    assert "isolate-customer-db" in netpol_yaml
    assert "backend-api" in netpol_yaml
    assert "port: 5432" in netpol_yaml

    bundle = ZeroTrustPolicyAuditor.generate_istio_hardened_bundle(namespace="secure-zone")
    assert "PeerAuthentication" in bundle
    assert "AuthorizationPolicy" in bundle
    assert "NetworkPolicy" in bundle


# -----------------------------------------------------------------------------
# 5. Master Engine & NetSpecterReport Ingestion Tests
# -----------------------------------------------------------------------------


def test_master_zerotrust_engine_demo() -> None:
    rep: ZeroTrustReport = ZeroTrustSpecterEngine.generate_demo_report("enterprise.corp")

    assert rep.target == "enterprise.corp"
    assert rep.overall_score > 0.0
    assert rep.blast_radius_summary is not None
    assert rep.service_mesh_audit is not None
    assert len(rep.generated_remediation_artifacts) >= 3

    # Test to_web_findings
    elevated_findings = rep.to_web_findings()
    assert len(elevated_findings) > 0
    assert any(
        "ZERO TRUST GAP" in f.title or "NIST SP 800-207" in f.title for f in elevated_findings
    )

    # Ingest into NetSpecterReport
    ns_report = NetSpecterReport(target="enterprise.corp")
    ns_report.zero_trust_report = rep
    ns_report.calculate_summary()

    # Verify that elevated findings are present in all_findings
    matching = [f for f in ns_report.all_findings if "ZERO TRUST" in f.title or "NIST" in f.title]
    assert len(matching) > 0


# -----------------------------------------------------------------------------
# 6. CLI Subcommand Tests (`netspecter zta ...`)
# -----------------------------------------------------------------------------


def test_cli_zta_evaluate() -> None:
    res = runner.invoke(cli_app, ["zta", "evaluate", "--target", "acme.corp"])
    assert res.exit_code == 0
    assert "NIST SP 800-207 Zero Trust Evaluation" in res.output
    assert "CISA 5 Pillars Maturity Breakdown" in res.output


def test_cli_zta_blast_radius() -> None:
    res = runner.invoke(cli_app, ["zta", "blast-radius", "--entrypoint", "workload-web-frontend"])
    assert res.exit_code == 0
    assert "Microsegmentation Blast Radius Analysis" in res.output
    assert "Lateral Movement Trajectories" in res.output


def test_cli_zta_mesh_audit() -> None:
    res = runner.invoke(cli_app, ["zta", "mesh-audit"])
    assert res.exit_code == 0
    assert "Service Mesh Zero Trust Audit" in res.output
    assert "Turnkey Hardened Istio Manifest Snippet" in res.output


def test_cli_zta_generate_policy() -> None:
    res = runner.invoke(cli_app, ["zta", "generate-policy", "--service", "vault-db"])
    assert res.exit_code == 0
    assert "isolate-vault-db" in res.output


def test_cli_zta_demo() -> None:
    res = runner.invoke(cli_app, ["zta", "demo"])
    assert res.exit_code == 0
    assert "Generated Zero Trust demonstration report" in res.output


# -----------------------------------------------------------------------------
# 7. Dashboard REST API Endpoint Tests (`/api/zerotrust/...`)
# -----------------------------------------------------------------------------


def test_dashboard_zerotrust_api_endpoints() -> None:
    app = create_app()
    client = TestClient(app)

    # 1. GET /api/zerotrust/overview
    r_overview = client.get("/api/zerotrust/overview")
    assert r_overview.status_code == 200
    data = r_overview.json()
    assert data["total_criteria"] >= 9
    assert len(data["default_topology_workloads"]) >= 8

    # 2. POST /api/zerotrust/evaluate
    r_eval = client.post(
        "/api/zerotrust/evaluate",
        json={
            "target": "api-zta.corp",
            "signals": {"has_fido2_mfa": True, "service_mesh_mtls": "STRICT"},
        },
    )
    assert r_eval.status_code == 200
    assert "overall_maturity_level" in r_eval.json()

    # 3. POST /api/zerotrust/blast-radius
    r_blast = client.post(
        "/api/zerotrust/blast-radius",
        json={"entrypoint": "workload-web-frontend"},
    )
    assert r_blast.status_code == 200
    assert "blast_radius_index" in r_blast.json()

    # 4. POST /api/zerotrust/mesh-audit
    r_mesh = client.post(
        "/api/zerotrust/mesh-audit",
        json={"manifests": "mode: STRICT\naction: DENY", "mesh_flavor": "Istio"},
    )
    assert r_mesh.status_code == 200
    assert r_mesh.json()["mtls_mode"] == "STRICT"

    # 5. GET /api/zerotrust/demo
    r_demo = client.get("/api/zerotrust/demo")
    assert r_demo.status_code == 200
    assert r_demo.json()["target"] == "enterprise-demo.corp"
