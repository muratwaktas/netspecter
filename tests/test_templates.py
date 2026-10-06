"""
Unit & Integration Tests for NetSpecter YAML Template Engine.
Validates template schemas, variable interpolation, matchers,
extractors, loaders, filters, and asynchronous execution against mock transports.
"""

from __future__ import annotations

import httpx
import pytest
from typer.testing import CliRunner

from netspecter.cli.main import app
from netspecter.core.models import RiskSeverity
from netspecter.templates.loader import TemplateLoader
from netspecter.templates.models import (
    Extractor,
    ExtractorType,
    HttpRequestStep,
    Matcher,
    MatcherCondition,
    MatcherPart,
    MatcherType,
    SecurityTemplate,
    TemplateInfo,
)
from netspecter.templates.runner import TemplateEngine, interpolate_variables


def test_interpolate_variables():
    """Verify contextual variable interpolation against diverse URL formats."""
    base_url = "https://sub.example.com:8443/api/v1"

    template_str = "{{Scheme}}://{{Hostname}} (Host: {{Host}}, Port: {{Port}}, Base: {{BaseURL}}, Root: {{RootURL}}, Path: {{Path}})"
    interpolated = interpolate_variables(template_str, base_url)

    assert "https://sub.example.com:8443" in interpolated
    assert "Host: sub.example.com" in interpolated
    assert "Port: 8443" in interpolated
    assert "Base: https://sub.example.com:8443/api/v1" in interpolated
    assert "Root: https://sub.example.com:8443" in interpolated
    assert "Path: /api/v1" in interpolated


def test_template_loader_load_builtin():
    """Verify all bundled community templates load and validate against Pydantic schema."""
    templates = TemplateLoader.load_builtin_templates()
    assert len(templates) >= 10

    ids = {t.id for t in templates}
    assert "env-file-disclosure" in ids
    assert "git-config-disclosure" in ids
    assert "docker-compose-exposure" in ids
    assert "database-dump-exposure" in ids
    assert "springboot-actuator-env" in ids
    assert "phpinfo-disclosure" in ids
    assert "apache-status-exposure" in ids
    assert "swagger-ui-detect" in ids
    assert "graphql-introspection-enabled" in ids

    for tmpl in templates:
        assert tmpl.id
        assert tmpl.info.name
        assert tmpl.info.severity in RiskSeverity
        assert len(tmpl.http) >= 1
        assert len(tmpl.http[0].path) >= 1


def test_template_filtering_by_tags_and_severity():
    """Verify template filtering logic across tags, severities, and IDs."""
    all_tmpls = TemplateLoader.load_builtin_templates()

    # Filter by tag
    exposure_tmpls = TemplateLoader.filter_templates(all_tmpls, tags=["exposure"])
    assert len(exposure_tmpls) >= 4
    for t in exposure_tmpls:
        assert any(tag.lower() == "exposure" for tag in t.info.tags)

    # Filter by severity
    critical_tmpls = TemplateLoader.filter_templates(all_tmpls, severities=["CRITICAL"])
    assert len(critical_tmpls) >= 2
    for t in critical_tmpls:
        assert t.info.severity == RiskSeverity.CRITICAL

    # Filter by ID
    id_tmpls = TemplateLoader.filter_templates(all_tmpls, ids=["phpinfo-disclosure"])
    assert len(id_tmpls) == 1
    assert id_tmpls[0].id == "phpinfo-disclosure"

    # Exclusions
    without_git = TemplateLoader.filter_templates(all_tmpls, exclude_ids=["git-config-disclosure"])
    assert not any(t.id == "git-config-disclosure" for t in without_git)


def test_template_loader_invalid_file(tmp_path):
    """Verify that corrupt or invalid YAML files do not crash the loader."""
    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("invalid: [unclosed list", encoding="utf-8")

    loaded = TemplateLoader.load_from_file(bad_yaml)
    assert loaded is None

    bad_schema = tmp_path / "invalid_schema.yaml"
    bad_schema.write_text("id: missing-info-block\nhttp: []", encoding="utf-8")

    loaded_schema = TemplateLoader.load_from_file(bad_schema)
    assert loaded_schema is None


@pytest.mark.asyncio
async def test_matcher_word_and_or_negative():
    """Verify word matchers with AND/OR conditions and negative inversions."""
    template = SecurityTemplate(
        id="test-word-matching",
        info=TemplateInfo(
            name="Test Word Matcher",
            severity=RiskSeverity.MEDIUM,
        ),
        http=[
            HttpRequestStep(
                method="GET",
                path=["/test"],
                matchers_condition=MatcherCondition.AND,
                matchers=[
                    Matcher(
                        type=MatcherType.WORD,
                        part=MatcherPart.BODY,
                        condition=MatcherCondition.AND,
                        words=["alpha", "beta"],
                    ),
                    Matcher(
                        type=MatcherType.WORD,
                        part=MatcherPart.BODY,
                        condition=MatcherCondition.OR,
                        words=["forbidden", "error"],
                        negative=True,  # Match only if NEITHER forbidden NOR error is present
                    ),
                ],
            )
        ],
    )

    def handler_success(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="alpha and beta are present here safely.")

    def handler_fail_forbidden(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="alpha and beta but forbidden found.")

    # 1. Success case
    transport_ok = httpx.MockTransport(handler_success)
    engine_ok = TemplateEngine(
        base_url="https://example.com",
        templates=[template],
        transport=transport_ok,
    )
    report_ok = await engine_ok.run()
    assert len(report_ok.matches) == 1
    assert report_ok.matches[0].template_id == "test-word-matching"

    # 2. Failure case (contains negative word)
    transport_fail = httpx.MockTransport(handler_fail_forbidden)
    engine_fail = TemplateEngine(
        base_url="https://example.com",
        templates=[template],
        transport=transport_fail,
    )
    report_fail = await engine_fail.run()
    assert len(report_fail.matches) == 0


@pytest.mark.asyncio
async def test_matcher_regex_and_extractor():
    """Verify regex pattern matching and token extraction."""
    template = SecurityTemplate(
        id="test-regex-extractor",
        info=TemplateInfo(
            name="Test Regex and Extractor",
            severity=RiskSeverity.HIGH,
        ),
        http=[
            HttpRequestStep(
                method="GET",
                path=["/version"],
                matchers=[
                    Matcher(
                        type=MatcherType.STATUS,
                        status=[200],
                    ),
                    Matcher(
                        type=MatcherType.REGEX,
                        part=MatcherPart.BODY,
                        regex=[r"ProductVersion:\s*([0-9]+\.[0-9]+\.[0-9]+)"],
                    ),
                ],
                extractors=[
                    Extractor(
                        name="product_ver",
                        type=ExtractorType.REGEX,
                        part=MatcherPart.BODY,
                        regex=[r"ProductVersion:\s*([0-9]+\.[0-9]+\.[0-9]+)"],
                        group=1,
                    )
                ],
            )
        ],
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, text="Server: Enterprise App\nProductVersion: 4.12.8\nStatus: OK"
        )

    transport = httpx.MockTransport(handler)
    engine = TemplateEngine(
        base_url="https://example.com",
        templates=[template],
        transport=transport,
    )

    report = await engine.run()
    assert len(report.matches) == 1
    match = report.matches[0]
    assert match.extracted_data.get("product_ver") == ["4.12.8"]
    assert len(report.findings) == 1
    assert "4.12.8" in report.findings[0].evidence


@pytest.mark.asyncio
async def test_template_engine_builtin_env_mock():
    """Verify built-in env-file-disclosure template detection against mock HTTP target."""
    all_tmpls = TemplateLoader.load_builtin_templates()
    env_tmpl = [t for t in all_tmpls if t.id == "env-file-disclosure"]
    assert len(env_tmpl) == 1

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.env":
            content = "APP_NAME=NetSpecter\nDB_PASSWORD=SuperSecretPass123!\nAWS_SECRET_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE\n"
            return httpx.Response(200, text=content)
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(handler)
    engine = TemplateEngine(
        base_url="https://vulnerable-site.test",
        templates=env_tmpl,
        transport=transport,
    )

    report = await engine.run()
    assert len(report.matches) == 1
    match = report.matches[0]
    assert match.template_id == "env-file-disclosure"
    assert match.severity == RiskSeverity.CRITICAL
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.severity == RiskSeverity.CRITICAL
    assert "Environment Configuration File Disclosure" in finding.title
    assert "DB_PASSWORD=" in finding.evidence or "Matched Indicators" in finding.evidence


def test_cli_template_commands():
    """Verify CLI template commands (list and run help)."""
    runner = CliRunner()

    # List command
    res_list = runner.invoke(app, ["template", "list", "-t", "exposure"])
    assert res_list.exit_code == 0
    assert "env-file-disclosure" in res_list.output
    assert "Available Security Audit Templates" in res_list.output

    # Help command
    res_help = runner.invoke(app, ["template", "run", "--help"])
    assert res_help.exit_code == 0
    assert "--templates" in res_help.output
    assert "--severity" in res_help.output
    assert "--tags" in res_help.output
