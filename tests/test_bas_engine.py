"""
Unit and integration tests for NetSpecter Breach and Attack Simulation (BAS) Engine.
Validates MITRE ATT&CK technique catalog, adversary threat profiles, kill-chain simulation,
defensive posture scoring, compliance gap calculations, and Sigma defense rules synthesis.
"""

from __future__ import annotations

from netspecter.bas.catalog import (
    TECHNIQUE_CATALOG,
    get_all_techniques,
    get_technique,
    list_techniques_by_tactic,
)
from netspecter.bas.engine import BasEngine, bas_engine
from netspecter.bas.models import (
    ComplianceFramework,
    DetectionVerdict,
    MitreTactic,
)
from netspecter.bas.profiles import get_profile, list_profiles


def test_technique_catalog_integrity() -> None:
    """Verify MITRE ATT&CK catalog contains all 14 tactics and expected technique data."""
    techniques = get_all_techniques()
    assert len(techniques) >= 20

    tactics_present = {t.tactic for t in techniques}
    # All 14 tactics must be covered
    for tactic in MitreTactic:
        assert tactic in tactics_present, f"Missing coverage for tactic: {tactic}"

    # Verify atomic tests and sigma rules presence on key techniques
    t1059 = get_technique("T1059.001")
    assert t1059 is not None
    assert t1059.name == "Command and Scripting Interpreter: PowerShell"
    assert t1059.tactic == MitreTactic.EXECUTION
    assert len(t1059.atomic_tests) > 0
    assert len(t1059.sigma_rules) > 0
    assert len(t1059.compliance_controls) > 0


def test_technique_retrieval_and_filtering() -> None:
    """Verify catalog queries by tactic and invalid technique handling."""
    recon_techs = list_techniques_by_tactic(MitreTactic.RECONNAISSANCE)
    assert len(recon_techs) >= 2
    assert any(t.technique_id == "T1595.002" for t in recon_techs)

    assert get_technique("NON_EXISTENT_TECHNIQUE") is None


def test_adversary_profiles_integrity() -> None:
    """Verify threat actor profiles (APT29, FIN7, Sandworm, Lazarus, LockBit 3.0, Full Spectrum)."""
    profiles = list_profiles()
    assert len(profiles) >= 6

    expected_slugs = {"apt29", "fin7", "sandworm", "lazarus", "lockbit3", "full_spectrum"}
    actual_slugs = {p.actor_id for p in profiles}
    assert expected_slugs.issubset(actual_slugs)

    for slug in expected_slugs:
        p = get_profile(slug)
        assert p is not None
        assert len(p.ordered_technique_ids) >= 10
        # Verify that all techniques in the profile actually exist in the catalog
        for tid in p.ordered_technique_ids:
            assert tid in TECHNIQUE_CATALOG, f"Profile {slug} references missing technique: {tid}"


def test_bas_simulation_baseline() -> None:
    """Test standard adversary simulation execution without target findings."""
    engine = BasEngine()
    report = engine.simulate_adversary(
        target="192.168.1.100",
        profile_id="apt29",
        dry_run=True,
    )

    assert report.campaign_id.startswith("bas-")
    assert report.target == "192.168.1.100"
    assert report.profile.actor_id == "apt29"
    assert report.total_techniques == len(report.results)
    assert report.total_techniques > 0

    # Scores must be bounded within [0, 100]
    assert 0.0 <= report.detection_posture_score <= 100.0
    assert 0.0 <= report.prevention_efficiency_score <= 100.0

    # Verdict counts sum
    total_verdicts = (
        report.blocked_count + report.detected_count + report.logged_count + report.blind_spot_count
    )
    assert total_verdicts == report.total_techniques

    # Check executive narrative
    assert "APT29" in report.executive_summary
    assert "192.168.1.100" in report.executive_summary


def test_bas_simulation_findings_correlation() -> None:
    """Test how real perimeter vulnerability findings alter emulation verdicts."""
    engine = BasEngine()

    # Case 1: Unpatched Remote Code Execution finding -> T1190 should become BLIND_SPOT
    vulnerable_findings = [
        {
            "title": "Remote Code Execution in Apache Struts",
            "severity": "CRITICAL",
            "description": "Unauthenticated OGNL expression injection allowing remote shell.",
        },
        {
            "title": "Plaintext AWS Secret Key in .env file",
            "severity": "HIGH",
            "description": "AWS credentials exposed publicly.",
        },
    ]

    vuln_report = engine.simulate_adversary(
        target="victim.corp",
        profile_id="fin7",
        dry_run=True,
        target_findings=vulnerable_findings,
    )

    # Check T1190 verdict
    t1190_res = next((r for r in vuln_report.results if r.technique_id == "T1190"), None)
    assert t1190_res is not None
    assert t1190_res.verdict == DetectionVerdict.BLIND_SPOT
    assert t1190_res.matched_vulnerability_finding is not None

    # Check T1552.001 verdict (credentials in files)
    t1552_res = next((r for r in vuln_report.results if r.technique_id == "T1552.001"), None)
    assert t1552_res is not None
    assert t1552_res.verdict == DetectionVerdict.BLIND_SPOT
    assert t1552_res.matched_vulnerability_finding is not None

    # Case 2: WAF blocking finding -> T1190 should become BLOCKED
    waf_findings = [
        {
            "title": "WAF Block Interception Active",
            "severity": "INFO",
            "description": "Cloudflare / AWS WAF rule blocked automated injection probes.",
        }
    ]

    waf_report = engine.simulate_adversary(
        target="protected.corp",
        profile_id="fin7",
        dry_run=True,
        target_findings=waf_findings,
    )

    t1190_waf = next((r for r in waf_report.results if r.technique_id == "T1190"), None)
    assert t1190_waf is not None
    assert t1190_waf.verdict == DetectionVerdict.BLOCKED


def test_compliance_matrix_calculation() -> None:
    """Test regulatory compliance gap assessment across multiple frameworks."""
    report = bas_engine.simulate_adversary(
        target="audit-scope.corp",
        profile_id="full_spectrum",
    )

    assert len(report.compliance_summaries) > 0
    frameworks_tested = {cs.framework for cs in report.compliance_summaries}
    assert ComplianceFramework.PCI_DSS_V4 in frameworks_tested
    assert ComplianceFramework.ISO_27001_2022 in frameworks_tested
    assert ComplianceFramework.NIST_CSF_V2 in frameworks_tested

    for cs in report.compliance_summaries:
        assert cs.total_controls_tested == cs.controls_passed + cs.controls_failed
        assert 0.0 <= cs.readiness_percentage <= 100.0


def test_sigma_defense_pack_generation() -> None:
    """Test synthesis of consolidated YAML Sigma rules for blind spots."""
    report = bas_engine.simulate_adversary(
        target="10.0.0.5",
        profile_id="sandworm",
        target_findings=[{"title": "Command Injection in Web Console", "severity": "CRITICAL"}],
    )

    yaml_pack = bas_engine.export_sigma_pack_yaml(report)
    assert "NetSpecter BAS Generated Sigma Defense Pack" in yaml_pack
    assert report.campaign_id in yaml_pack
    assert "Sandworm" in yaml_pack
    if report.blind_spot_count > 0:
        assert "title:" in yaml_pack
        assert "logsource:" in yaml_pack
        assert "detection:" in yaml_pack


def test_enterprise_matrix_overlay() -> None:
    """Test generating 14-tactic grid with campaign verdict overlay."""
    campaign = bas_engine.simulate_adversary(target="test.corp", profile_id="apt29")
    matrix = bas_engine.get_enterprise_matrix(campaign_report=campaign)

    assert matrix["total_tactics"] == 14
    assert matrix["total_techniques"] >= 20
    assert len(matrix["tactics"]) == 14

    # Check that tactics contain techniques with overlaid verdicts
    has_tested_technique = False
    for tac in matrix["tactics"]:
        for tech in tac["techniques"]:
            if tech["verdict"] in ("BLOCKED", "DETECTED", "LOGGED", "BLIND_SPOT"):
                has_tested_technique = True
                break
    assert has_tested_technique
