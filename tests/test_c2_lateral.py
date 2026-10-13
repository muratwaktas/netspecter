"""
Unit and Integration Tests for NetSpecter C2 Beaconing & Lateral Movement Simulation Suite
(netspecter.c2, CLI & Dashboard REST API).
Validates malleable C2 egress profiles, sleep/jitter calculations, multi-hop lateral
pivoting trajectories, MITRE ATT&CK mapping, and EDR detection footprint synthesis.
"""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from netspecter.c2.lateral_engine import LateralEngine
from netspecter.c2.malleable import BUILTIN_MALLEABLE_PROFILES, MalleableEngine
from netspecter.c2.models import (
    BeaconInstance,
    BeaconProtocol,
    C2SimulationReport,
    HostZone,
    LateralMovementPlan,
    LateralTechnique,
)
from netspecter.c2.simulator import C2Simulator
from netspecter.cli.main import app as cli_app
from netspecter.core.models import HostFinding, NetSpecterReport
from netspecter.dashboard.app import create_app

runner = CliRunner()


# ==============================================================================
# 1. Malleable Profile & Timing Jitter Tests
# ==============================================================================


def test_malleable_profiles_retrieval():
    assert "apt29_cozy_bear" in BUILTIN_MALLEABLE_PROFILES
    assert "apt28_fancy_bear" in BUILTIN_MALLEABLE_PROFILES
    assert "cobalt_strike_jquery" in BUILTIN_MALLEABLE_PROFILES

    p_apt29 = MalleableEngine.get_profile("apt29_cozy_bear")
    assert p_apt29.protocol == BeaconProtocol.HTTPS
    assert p_apt29.sleep_interval_sec == 10.0
    assert p_apt29.jitter_percent == 30.0
    assert len(p_apt29.uri_paths) > 0
    assert "Authorization" in p_apt29.http_headers

    # Fallback default
    p_default = MalleableEngine.get_profile("unknown_profile_xyz")
    assert p_default.name == "apt29_cozy_bear"


def test_malleable_sleep_jitter_calculation():
    base_sleep = 10.0
    jitter = 20.0  # ±20% -> [8.0, 12.0]

    for _ in range(50):
        val = MalleableEngine.calculate_sleep_jitter(base_sleep, jitter)
        assert 7.9 <= val <= 12.1

    # Zero jitter test
    zero_val = MalleableEngine.calculate_sleep_jitter(5.0, 0.0)
    assert zero_val == 5.0


def test_beacon_checkin_telemetry_synthesis():
    p_dns = MalleableEngine.get_profile("apt28_fancy_bear")
    beacon = BeaconInstance(
        host_ip="10.100.4.15",
        hostname="dmz-web-gw.corp.internal",
        zone=HostZone.PERIMETER_DMZ,
        username="www-data",
        is_elevated=False,
    )

    checkin = MalleableEngine.synthesize_beacon_checkin(beacon, p_dns)
    assert checkin["beacon_id"] == beacon.beacon_id
    assert checkin["protocol"] == "DNS"
    assert "dns_query" in checkin
    assert p_dns.dns_subdomain in checkin["dns_query"]
    assert checkin["privileges"] == "LOW (Unprivileged)"


# ==============================================================================
# 2. Lateral Movement Engine Tests
# ==============================================================================


def test_lateral_engine_footprint_catalog():
    fp_winrm = LateralEngine.get_footprint(LateralTechnique.WINRM_EXEC)
    assert fp_winrm.mitre_technique_id == "T1021.006"
    assert 1 in fp_winrm.sysmon_event_ids
    assert 4624 in fp_winrm.windows_event_ids
    assert "wsmprovhost.exe" in fp_winrm.process_spawned
    assert fp_winrm.detection_risk == "Medium (Detectable)"

    fp_psexec = LateralEngine.get_footprint(LateralTechnique.SMB_PSEXEC)
    assert fp_psexec.mitre_technique_id == "T1021.002"
    assert 7045 in fp_psexec.windows_event_ids  # Service creation
    assert "High" in fp_psexec.detection_risk


def test_build_enterprise_lateral_plan():
    entry_beacon = BeaconInstance(
        host_ip="10.100.4.15",
        hostname="gw-dmz.corp.internal",
        zone=HostZone.PERIMETER_DMZ,
        username="www-data",
        is_elevated=False,
    )

    plan = LateralEngine.build_enterprise_lateral_plan(
        entry_beacon=entry_beacon,
        target_objective="Active Directory Domain Controller (DC01)",
    )

    assert isinstance(plan, LateralMovementPlan)
    assert plan.total_hops == 3
    assert len(plan.hops) == 3

    # Hop 1: SOCKS Tunnel from DMZ to Internal App Server
    h1 = plan.hops[0]
    assert h1.source_zone == HostZone.PERIMETER_DMZ
    assert h1.target_zone == HostZone.INTERNAL_APP_SERVER
    assert h1.technique == LateralTechnique.SOCKS_TUNNEL

    # Hop 2: Remote Execution to Workstation
    h2 = plan.hops[1]
    assert h2.target_zone == HostZone.CORPORATE_WORKSTATION

    # Hop 3: Pass-the-Hash to Domain Controller
    h3 = plan.hops[2]
    assert h3.target_zone == HostZone.ACTIVE_DIRECTORY_CORE
    assert h3.technique == LateralTechnique.PASS_THE_HASH

    # Scoring and narrative
    assert 0.0 < plan.cumulative_stealth_score <= 1.0
    assert 0.0 <= plan.detection_probability <= 1.0
    assert len(plan.anticipated_soc_alerts) >= 2
    assert "Choke point" in plan.narrative or "choke point" in plan.narrative


# ==============================================================================
# 3. C2 Simulator Tests
# ==============================================================================


def test_c2_simulator_run_simulation():
    report = NetSpecterReport(
        target="corp.internal",
        hosts=[HostFinding(ip="10.100.4.15", hostname="gateway.corp.internal")],
    )

    sim_report = C2Simulator.run_simulation(
        target_org="FinTech Cloud Corp",
        profile_name="apt29_cozy_bear",
        entry_ip="10.100.4.15",
        target_objective="Active Directory Domain Controller (DC01)",
        report=report,
    )

    assert isinstance(sim_report, C2SimulationReport)
    assert sim_report.target_organization == "FinTech Cloud Corp"
    assert len(sim_report.active_beacons) == 1
    assert len(sim_report.lateral_plans) == 1
    assert len(sim_report.mitre_ttps_covered) >= 5
    assert len(sim_report.edr_detection_matrix) == 3
    assert sim_report.overall_resilience_rating in ("HIGH", "MODERATE", "CRITICAL_EXPOSURE")
    assert "Micro-Segmentation" in sim_report.choke_point_isolation_recommendation


# ==============================================================================
# 4. CLI Subcommand Tests
# ==============================================================================


def test_cli_c2_profiles():
    result = runner.invoke(cli_app, ["c2", "profiles"])
    assert result.exit_code == 0
    assert "NetSpecter Malleable C2 Adversary Profiles" in result.output
    assert "APT29" in result.output
    assert "Cobalt" in result.output


def test_cli_c2_beacon_simulation():
    result = runner.invoke(
        cli_app,
        ["c2", "beacon", "--profile", "apt29_cozy_bear", "--count", "3", "--host", "10.100.4.15"],
    )
    assert result.exit_code == 0
    assert "Beacon Telemetry Feed" in result.output
    assert "compromised-10-100-4-15" in result.output
    assert "seconds" in result.output


def test_cli_c2_lateral_simulation(tmp_path: Path):
    output_file = tmp_path / "c2_report.json"
    result = runner.invoke(
        cli_app,
        [
            "c2",
            "lateral",
            "--from",
            "10.100.4.15",
            "--to",
            "Active Directory Domain Controller (DC01)",
            "--profile",
            "apt29_cozy_bear",
            "--output",
            str(output_file),
        ],
    )
    assert result.exit_code == 0
    assert "Multi-Hop Lateral Movement Trajectory" in result.output
    assert "Anticipated EDR & SOC Detection Telemetry Footprint" in result.output
    assert "Strategic Choke Point Isolation Directive" in result.output

    assert output_file.exists()
    data = json.loads(output_file.read_text(encoding="utf-8"))
    assert "lateral_plans" in data
    assert len(data["lateral_plans"]) > 0


# ==============================================================================
# 5. Dashboard REST API Endpoint Tests
# ==============================================================================


def test_dashboard_c2_api_endpoints():
    app = create_app()
    client = TestClient(app)

    # 1. Profiles list
    resp_prof = client.get("/api/c2/profiles")
    assert resp_prof.status_code == 200
    assert len(resp_prof.json()["profiles"]) >= 3

    # 2. Beacon test
    resp_beacon = client.post(
        "/api/c2/beacon-test",
        json={"profile_name": "apt29_cozy_bear", "host_ip": "10.100.4.15"},
    )
    assert resp_beacon.status_code == 200
    assert "checkin" in resp_beacon.json()
    assert resp_beacon.json()["checkin"]["protocol"] == "HTTPS"

    # 3. Simulate lateral movement
    resp_sim = client.post(
        "/api/c2/simulate",
        json={
            "target_org": "Corp Security Test",
            "profile_name": "apt29_cozy_bear",
            "entry_ip": "10.100.4.15",
            "target_objective": "DC01",
        },
    )
    assert resp_sim.status_code == 200
    sim_data = resp_sim.json()
    assert sim_data["target_organization"] == "Corp Security Test"
    assert len(sim_data["lateral_plans"]) > 0
    assert len(sim_data["edr_detection_matrix"]) > 0

    # 4. TTPs catalog
    resp_ttps = client.get("/api/c2/ttps")
    assert resp_ttps.status_code == 200
    assert len(resp_ttps.json()["techniques"]) >= 5
