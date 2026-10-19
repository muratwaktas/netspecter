"""
Unit and Integration Tests for NetSpecter Advanced Web Intruder & Fuzzing Workbench
(netspecter.fuzzer.intruder, CLI & Dashboard REST API).
Validates template parsing, Sniper/Battering Ram/Pitchfork/Cluster Bomb attack modes,
transformation pipelines, statistical anomaly detection, and REST endpoints.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from netspecter.cli.main import app as cli_app
from netspecter.dashboard.app import create_app
from netspecter.fuzzer.intruder.anomaly_detector import AnomalyDetector, BaselineProfile
from netspecter.fuzzer.intruder.engine import IntruderEngine
from netspecter.fuzzer.intruder.models import (
    GrepMatchRule,
    GrepRule,
    IntruderAttackMode,
    IntruderConfig,
    IntruderJobStatus,
    IntruderResult,
    PayloadProcessorConfig,
    PayloadProcessorType,
    PayloadSetConfig,
    PayloadType,
)
from netspecter.fuzzer.intruder.payload_engine import PayloadEngine
from netspecter.fuzzer.intruder.template_parser import TemplateParser

runner = CliRunner()


# ==============================================================================
# 1. Template Parser Tests
# ==============================================================================


def test_template_parser_simple_url():
    raw = "https://target.corp/api/v1/user?id=§100§&role=§admin§"
    parsed = TemplateParser.parse(raw)

    assert parsed.method == "GET"
    assert parsed.url == raw
    assert len(parsed.markers) == 2
    assert parsed.baseline_payloads == ["100", "admin"]
    assert parsed.markers[0].original_value == "100"
    assert parsed.markers[1].original_value == "admin"

    # Test substitution
    method, url, headers, body = TemplateParser.substitute(parsed, ["999", "superadmin"])
    assert method == "GET"
    assert url == "https://target.corp/api/v1/user?id=999&role=superadmin"
    assert body == ""


def test_template_parser_raw_http_request():
    raw_http = (
        "POST /api/login HTTP/1.1\r\n"
        "Host: api.target.corp\r\n"
        "User-Agent: NetSpecter/1.0\r\n"
        "X-Custom-Token: §token123§\r\n"
        "Content-Type: application/json\r\n"
        "\r\n"
        '{"user": "§admin§", "pass": "§secret§"}'
    )
    parsed = TemplateParser.parse(raw_http, target_base_url="https://api.target.corp")

    assert parsed.method == "POST"
    assert parsed.url == "https://api.target.corp/api/login"
    assert parsed.headers["Host"] == "api.target.corp"
    assert parsed.headers["X-Custom-Token"] == "§token123§"
    assert len(parsed.markers) == 3
    assert parsed.baseline_payloads == ["token123", "admin", "secret"]

    # Substitute values
    method, url, headers, body = TemplateParser.substitute(
        parsed,
        ["tok_xyz", "root", "toor"],
    )
    assert method == "POST"
    assert headers["X-Custom-Token"] == "tok_xyz"
    assert body == '{"user": "root", "pass": "toor"}'


# ==============================================================================
# 2. Payload Engine & Attack Modes Tests
# ==============================================================================


def test_payload_generators_wordlist_and_numbers():
    # Number range generator with zero padding
    cfg_num = PayloadSetConfig(
        set_id=1,
        payload_type=PayloadType.NUMBERS,
        range_min=1,
        range_max=5,
        range_step=2,
        range_pad_digits=4,
    )
    nums = PayloadEngine.generate_raw_set(cfg_num)
    assert nums == ["0001", "0003", "0005"]

    # Hex numbers
    cfg_hex = PayloadSetConfig(
        set_id=1,
        payload_type=PayloadType.NUMBERS,
        range_min=10,
        range_max=12,
        range_base="hex",
    )
    hex_nums = PayloadEngine.generate_raw_set(cfg_hex)
    assert hex_nums == ["a", "b", "c"]

    # Built-in wordlist
    cfg_wl = PayloadSetConfig(
        set_id=1,
        payload_type=PayloadType.WORDLIST,
        wordlist_path="sqli_auth_bypass",
    )
    sqli_list = PayloadEngine.generate_raw_set(cfg_wl)
    assert len(sqli_list) >= 5
    assert "' OR '1'='1" in sqli_list


def test_payload_processors_pipeline():
    val = "admin' OR '1'='1"

    # URL encode
    p1 = PayloadProcessorConfig(processor_type=PayloadProcessorType.URL_ENCODE)
    res1 = PayloadEngine.apply_processors(val, [p1])
    assert "%27" in res1

    # Base64 encode
    p2 = PayloadProcessorConfig(processor_type=PayloadProcessorType.BASE64_ENCODE)
    res2 = PayloadEngine.apply_processors("hello", [p2])
    assert res2 == "aGVsbG8="

    # Prefix and Suffix
    p3 = PayloadProcessorConfig(
        processor_type=PayloadProcessorType.PREFIX_SUFFIX,
        prefix="Bearer ",
        suffix="_end",
    )
    res3 = PayloadEngine.apply_processors("TOKEN", [p3])
    assert res3 == "Bearer TOKEN_end"

    # MD5 hash
    p4 = PayloadProcessorConfig(processor_type=PayloadProcessorType.MD5_HASH)
    res4 = PayloadEngine.apply_processors("admin", [p4])
    assert res4 == "21232f297a57a5a743894a0e4a801fc3"


def test_attack_modes_orchestration():
    # 2 marker positions with baseline ["base0", "base1"]
    set1 = PayloadSetConfig(items=["p1", "p2", "p3"])
    set2 = PayloadSetConfig(items=["x1", "x2"])

    # 1. SNIPER:
    # 2 positions * 3 items = 6 requests
    # Pos 0 fuzzed while Pos 1 is base1, then Pos 1 fuzzed while Pos 0 is base0
    sniper_stream = list(
        PayloadEngine.orchestrate_attack_stream(
            attack_mode=IntruderAttackMode.SNIPER,
            payload_sets=[set1],
            marker_count=2,
            baseline_payloads=["base0", "base1"],
        )
    )
    assert len(sniper_stream) == 6
    assert sniper_stream[0] == (0, ["p1", "base1"])
    assert sniper_stream[1] == (0, ["p2", "base1"])
    assert sniper_stream[2] == (0, ["p3", "base1"])
    assert sniper_stream[3] == (1, ["base0", "p1"])
    assert sniper_stream[4] == (1, ["base0", "p2"])
    assert sniper_stream[5] == (1, ["base0", "p3"])

    # 2. BATTERING RAM:
    # 3 items = 3 requests, identical payload across all positions
    ram_stream = list(
        PayloadEngine.orchestrate_attack_stream(
            attack_mode=IntruderAttackMode.BATTERING_RAM,
            payload_sets=[set1],
            marker_count=2,
            baseline_payloads=["base0", "base1"],
        )
    )
    assert len(ram_stream) == 3
    assert ram_stream[0] == (0, ["p1", "p1"])
    assert ram_stream[1] == (0, ["p2", "p2"])
    assert ram_stream[2] == (0, ["p3", "p3"])

    # 3. PITCHFORK:
    # min(len(set1), len(set2)) = min(3, 2) = 2 requests
    pitch_stream = list(
        PayloadEngine.orchestrate_attack_stream(
            attack_mode=IntruderAttackMode.PITCHFORK,
            payload_sets=[set1, set2],
            marker_count=2,
            baseline_payloads=["base0", "base1"],
        )
    )
    assert len(pitch_stream) == 2
    assert pitch_stream[0] == (0, ["p1", "x1"])
    assert pitch_stream[1] == (0, ["p2", "x2"])

    # 4. CLUSTER BOMB:
    # 3 items * 2 items = 6 requests (Cartesian product)
    cluster_stream = list(
        PayloadEngine.orchestrate_attack_stream(
            attack_mode=IntruderAttackMode.CLUSTER_BOMB,
            payload_sets=[set1, set2],
            marker_count=2,
            baseline_payloads=["base0", "base1"],
        )
    )
    assert len(cluster_stream) == 6
    assert cluster_stream[0] == (0, ["p1", "x1"])
    assert cluster_stream[1] == (0, ["p1", "x2"])
    assert cluster_stream[2] == (0, ["p2", "x1"])
    assert cluster_stream[3] == (0, ["p2", "x2"])
    assert cluster_stream[4] == (0, ["p3", "x1"])
    assert cluster_stream[5] == (0, ["p3", "x2"])


# ==============================================================================
# 3. Anomaly & Side-Channel Detector Tests
# ==============================================================================


def test_anomaly_detector_status_shift_and_length():
    baseline = BaselineProfile(
        status_codes=[404, 404, 404],
        lengths=[120, 120, 120],
        word_counts=[10, 10, 10],
        round_trip_times=[50.0, 50.0, 50.0],
    )
    detector = AnomalyDetector(baseline=baseline)

    # 1. Normal response (matching baseline)
    res_normal = IntruderResult(
        request_id=1,
        payload_values=["test"],
        status_code=404,
        response_length=120,
        word_count=10,
        round_trip_ms=52.0,
    )
    detector.analyze_response(res_normal, "Not Found", [], [])
    assert not res_normal.is_anomaly
    assert res_normal.anomaly_score < 0.3

    # 2. Status shift anomaly (404 -> 200 OK)
    res_shift = IntruderResult(
        request_id=2,
        payload_values=["admin"],
        status_code=200,
        response_length=850,
        word_count=80,
        round_trip_ms=60.0,
    )
    detector.analyze_response(res_shift, "Welcome Administrator Dashboard", [], [])
    assert res_shift.is_anomaly
    assert res_shift.anomaly_score >= 0.7
    assert any("Status Shift" in r for r in res_shift.anomaly_reasons)


def test_anomaly_detector_timing_side_channel():
    baseline = BaselineProfile(
        status_codes=[200, 200],
        lengths=[300, 300],
        word_counts=[20, 20],
        round_trip_times=[80.0, 90.0],
    )
    detector = AnomalyDetector(baseline=baseline)

    # Time-based blind injection response (> 5000ms delay)
    res_time = IntruderResult(
        request_id=3,
        payload_values=["1' AND SLEEP(5)--"],
        status_code=200,
        response_length=300,
        word_count=20,
        round_trip_ms=5150.0,
    )
    detector.analyze_response(res_time, "OK", [], [])
    assert res_time.is_anomaly
    assert res_time.anomaly_score >= 0.9
    assert any("Timing Outlier" in r for r in res_time.anomaly_reasons)


def test_anomaly_detector_signatures_and_token_grep():
    detector = AnomalyDetector()

    res_vuln = IntruderResult(
        request_id=4,
        payload_values=["'"],
        status_code=500,
        response_length=1500,
        word_count=120,
        round_trip_ms=100.0,
    )
    body = "Error occurred: You have an error in your SQL syntax; check the manual that corresponds to your MySQL server"

    extract_rules = [GrepRule(name="token", regex=r"Error occurred: (.*?);", group_index=1)]
    match_rules = [GrepMatchRule(name="error_flag", pattern="SQL syntax")]

    detector.analyze_response(res_vuln, body, extract_rules, match_rules)
    assert res_vuln.is_anomaly
    assert "token" in res_vuln.extracted_tokens
    assert "error in your SQL syntax" in res_vuln.extracted_tokens["token"]
    assert "error_flag" in res_vuln.matched_flags
    assert "MySQL Error" in res_vuln.matched_flags


# ==============================================================================
# 4. Intruder Engine Execution Tests
# ==============================================================================


def test_intruder_engine_full_run_and_exports():
    config = IntruderConfig(
        attack_mode=IntruderAttackMode.SNIPER,
        template_raw="https://test.local/api/search?q=§alpha§",
        payload_sets=[PayloadSetConfig(items=["p1", "p2"])],
        concurrency=2,
    )
    engine = IntruderEngine(config)

    # Mock calibrate_baseline and client requests
    mock_resp_normal = AsyncMock()
    mock_resp_normal.status_code = 200
    mock_resp_normal.content = b"Results for query"
    mock_resp_normal.text = "Results for query"

    with patch("httpx.AsyncClient.request", new_callable=AsyncMock) as mock_req:
        mock_req.return_value = mock_resp_normal
        results = asyncio.run(engine.run())

    assert len(results) == 2
    assert engine.summary.status == IntruderJobStatus.COMPLETED
    assert engine.summary.completed_requests == 2

    # CSV and JSON export
    csv_text = engine.export_csv()
    assert "Request,Payloads,Status" in csv_text
    assert "p1" in csv_text

    json_text = engine.export_json()
    assert '"completed_requests": 2' in json_text


# ==============================================================================
# 5. CLI Subcommand Tests
# ==============================================================================


def test_cli_intruder_wordlists():
    result = runner.invoke(cli_app, ["intruder", "wordlists"])
    assert result.exit_code == 0
    assert "sqli_auth_bypass" in result.output
    assert "lfi_traversal" in result.output
    assert "xss_polyglots" in result.output


def test_cli_intruder_run_with_template(tmp_path: Path):
    template_file = tmp_path / "req.txt"
    template_file.write_text("https://test.local/test?param=§1§", encoding="utf-8")

    with patch(
        "netspecter.fuzzer.intruder.engine.IntruderEngine.run", new_callable=AsyncMock
    ) as mock_run:
        mock_run.return_value = [
            IntruderResult(
                request_id=1,
                payload_values=["test1"],
                status_code=200,
                response_length=250,
                word_count=20,
                round_trip_ms=45.0,
            )
        ]
        result = runner.invoke(
            cli_app,
            ["intruder", "run", str(template_file), "--payload", "test1", "--mode", "sniper"],
        )
        assert result.exit_code == 0
        assert "NetSpecter Intruder Results" in result.output


# ==============================================================================
# 6. Dashboard REST API Endpoint Tests
# ==============================================================================


def test_dashboard_intruder_api_endpoints():
    app = create_app()
    client = TestClient(app)

    # 1. Get wordlists
    resp_wl = client.get("/api/intruder/wordlists")
    assert resp_wl.status_code == 200
    assert len(resp_wl.json()["wordlists"]) >= 5

    # 2. Start Intruder Job
    with patch(
        "netspecter.fuzzer.intruder.engine.IntruderEngine.run", new_callable=AsyncMock
    ) as mock_run:
        mock_run.return_value = []
        resp_start = client.post(
            "/api/intruder/start",
            json={
                "template_raw": "https://test.local/api?id=§1§",
                "attack_mode": "sniper",
                "payloads": ["a", "b"],
                "concurrency": 2,
            },
        )
        assert resp_start.status_code == 200
        job_data = resp_start.json()
        job_id = job_data["job_id"]
        assert "job-" in job_id

        # 3. List Jobs
        resp_list = client.get("/api/intruder/jobs")
        assert resp_list.status_code == 200
        assert any(j["job_id"] == job_id for j in resp_list.json()["jobs"])

        # 4. Job Status
        resp_status = client.get(f"/api/intruder/jobs/{job_id}")
        assert resp_status.status_code == 200
        assert "summary" in resp_status.json()

        # 5. Stop Job
        resp_stop = client.post(f"/api/intruder/jobs/{job_id}/stop")
        assert resp_stop.status_code == 200
        assert resp_stop.json()["status"] == "cancelled"


def test_dashboard_intruder_api_404():
    app = create_app()
    client = TestClient(app)

    resp = client.get("/api/intruder/jobs/non-existent-job-id")
    assert resp.status_code == 404
    assert "Intruder job not found" in resp.json()["detail"]
