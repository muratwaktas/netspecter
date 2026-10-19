"""
Unit tests for NetSpecter Cloud, Container & Identity Security Layer (netspecter.cloud).
Tests cloud storage bucket reconnaissance (S3, GCS, Azure), Docker & Kubernetes daemon
exposure probes, IMDS SSRF vectors, JWT cryptographic integrity audits, and CLI execution.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

import httpx
import pytest
from typer.testing import CliRunner

from netspecter.cli.main import app
from netspecter.cloud.buckets import CloudBucketAuditor
from netspecter.cloud.containers import ContainerMicroserviceAuditor
from netspecter.cloud.engine import AsyncCloudAuditor
from netspecter.cloud.imds import CloudMetadataAuditor
from netspecter.cloud.jwt import JwtSecurityAuditor
from netspecter.cloud.models import BucketStatus, CloudFindingType, CloudProvider
from netspecter.core.models import RiskSeverity

runner = CliRunner()


# ==============================================================================
# Helper to build valid test JWTs
# ==============================================================================


def make_jwt(header: dict, payload: dict, secret: str | None = None) -> str:
    """Construct a Base64URL-encoded JWT token with optional HMAC-SHA256 signature."""

    def b64url(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")

    h_b64 = b64url(json.dumps(header).encode("utf-8"))
    p_b64 = b64url(json.dumps(payload).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}"

    if secret is not None and header.get("alg") == "HS256":
        sig_bytes = hmac.new(
            secret.encode("utf-8"),
            signing_input.encode("ascii"),
            hashlib.sha256,
        ).digest()
        sig_b64 = b64url(sig_bytes)
        return f"{signing_input}.{sig_b64}"
    return f"{signing_input}."


# ==============================================================================
# 1. CLOUD STORAGE BUCKET TESTS
# ==============================================================================


def test_bucket_candidate_permutations() -> None:
    """Test candidate bucket name generation for target domains."""
    names = CloudBucketAuditor.generate_candidate_names("https://acme-corp.com/api")
    assert "acme-corp" in names
    assert "acme-corp-static" in names
    assert "acme-corp-backup" in names
    # Verify every generated name adheres to S3 bucket naming requirements (length, allowed chars)
    for name in names:
        assert 3 <= len(name) <= 63
        assert not name.startswith("-")
        assert not name.endswith("-")


@pytest.mark.asyncio
async def test_s3_bucket_public_listing() -> None:
    """Test detection of publicly listable Amazon S3 bucket via XML ListBucketResult."""
    s3_xml_response = """<?xml version="1.0" encoding="UTF-8"?>
    <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
        <Name>testcorp-backup</Name>
        <Contents><Key>database.sql.gz</Key><Size>1048576</Size></Contents>
        <Contents><Key>config.prod.env</Key><Size>4096</Size></Contents>
    </ListBucketResult>
    """

    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if "testcorp-backup.s3.amazonaws.com" in url_str:
            return httpx.Response(200, text=s3_xml_response)
        return httpx.Response(404, text="NoSuchBucket")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        auditor = CloudBucketAuditor()
        buckets, security_findings = await auditor.audit("testcorp", client)

    public_buckets = [b for b in buckets if b.is_public]
    assert len(public_buckets) >= 1
    target_b = next(b for b in public_buckets if b.name == "testcorp-backup")
    assert target_b.provider == CloudProvider.AWS
    assert target_b.status == BucketStatus.OPEN_LISTABLE

    assert len(security_findings) >= 1
    assert any(f.severity == RiskSeverity.CRITICAL for f in security_findings)


@pytest.mark.asyncio
async def test_azure_and_gcs_bucket_forbidden() -> None:
    """Test detection of protected/forbidden cloud storage buckets."""

    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if "storage.googleapis.com" in url_str or "blob.core.windows.net" in url_str:
            return httpx.Response(403, text="AccessDenied")
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        auditor = CloudBucketAuditor()
        buckets, security_findings = await auditor.audit("internal-corp", client)

    # 403 Forbidden buckets should be recorded as protected, not public security alerts
    protected = [b for b in buckets if b.status == BucketStatus.PROTECTED_FORBIDDEN]
    assert len(protected) >= 1
    assert all(not b.is_public for b in protected)
    assert len(security_findings) == 0


# ==============================================================================
# 2. CONTAINER & ORCHESTRATOR MICROSERVICE TESTS
# ==============================================================================


@pytest.mark.asyncio
async def test_exposed_docker_daemon_detection() -> None:
    """Test identifying unauthenticated Docker daemon on port 2375."""
    docker_version_json = json.dumps(
        {
            "Platform": {"Name": "Docker Engine - Community"},
            "Components": [],
            "Version": "20.10.12",
            "ApiVersion": "1.41",
            "MinAPIVersion": "1.12",
            "GitCommit": "e91ed57",
            "GoVersion": "go1.16.12",
            "Os": "linux",
            "Arch": "amd64",
        }
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.port == 2375 and "/v1.24/version" in request.url.path:
            return httpx.Response(200, text=docker_version_json)
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        auditor = ContainerMicroserviceAuditor()
        findings = await auditor.audit("cluster.corp.internal", client)

    docker_findings = [f for f in findings if f.provider == CloudProvider.DOCKER]
    assert len(docker_findings) == 1
    assert docker_findings[0].severity == RiskSeverity.CRITICAL
    assert "Port 2375" in docker_findings[0].title


@pytest.mark.asyncio
async def test_exposed_kubelet_and_k8s_api() -> None:
    """Test identifying exposed Kubernetes API Server (:6443) and Kubelet (:10255)."""
    k8s_version_json = json.dumps(
        {
            "major": "1",
            "minor": "28",
            "gitVersion": "v1.28.2",
            "platform": "linux/amd64",
        }
    )
    kubelet_pods_json = json.dumps(
        {
            "kind": "PodList",
            "apiVersion": "v1",
            "items": [{"metadata": {"name": "payment-pod"}}],
        }
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.port == 6443 and "/version" in request.url.path:
            return httpx.Response(200, text=k8s_version_json)
        if request.url.port == 10255 and "/pods" in request.url.path:
            return httpx.Response(200, text=kubelet_pods_json)
        return httpx.Response(500, text="Down")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        auditor = ContainerMicroserviceAuditor()
        findings = await auditor.audit("k8s.node1.net", client)

    k8s_findings = [f for f in findings if f.provider == CloudProvider.KUBERNETES]
    assert len(k8s_findings) == 2
    titles = [f.title for f in k8s_findings]
    assert any("6443" in t for t in titles)
    assert any("10255" in t for t in titles)


# ==============================================================================
# 3. JWT CRYPTOGRAPHIC INTEGRITY TESTS
# ==============================================================================


def test_jwt_none_algorithm_vulnerability() -> None:
    """Test detection of algorithm 'none' token bypass."""
    auditor = JwtSecurityAuditor()
    none_token = make_jwt(
        header={"alg": "none", "typ": "JWT"},
        payload={"user": "admin", "role": "superadmin"},
    )
    findings = auditor.audit_token(none_token)
    assert len(findings) >= 1
    none_finding = next(f for f in findings if "none" in f.title.lower())
    assert none_finding.severity == RiskSeverity.CRITICAL
    assert none_finding.finding_type == CloudFindingType.JWT_SECURITY_FLAW


def test_jwt_weak_hmac_secret_cracked() -> None:
    """Test recovery of weak HMAC secret from dictionary list."""
    auditor = JwtSecurityAuditor()
    weak_token = make_jwt(
        header={"alg": "HS256", "typ": "JWT"},
        payload={"sub": "12345", "name": "Alice"},
        secret="secret",
    )
    findings = auditor.audit_token(weak_token)
    cracked = [f for f in findings if "Weak HMAC Secret" in f.title]
    assert len(cracked) == 1
    assert "secret" in cracked[0].evidence
    assert cracked[0].severity == RiskSeverity.CRITICAL


def test_jwt_expired_and_sensitive_claims() -> None:
    """Test flagging expired tokens and sensitive password claims in payload."""
    auditor = JwtSecurityAuditor()
    past_timestamp = time.time() - 3600  # Expired 1 hour ago
    expired_token = make_jwt(
        header={"alg": "HS256", "typ": "JWT"},
        payload={
            "sub": "user_42",
            "exp": past_timestamp,
            "user_password": "PlaintextPassword123!",
        },
        secret="very_strong_random_secret_that_is_not_in_any_dictionary_1234567890",
    )
    findings = auditor.audit_token(expired_token)
    titles = [f.title for f in findings]
    assert any("Expired JWT Token" in t for t in titles)
    assert any("Sensitive Credentials Disclosed" in t for t in titles)


def test_jwt_extract_and_audit() -> None:
    """Test regex extraction and multi-token auditing from raw HTTP header text."""
    auditor = JwtSecurityAuditor()
    token1 = make_jwt({"alg": "none"}, {"admin": True})
    token2 = make_jwt({"alg": "HS256"}, {"role": "guest"}, secret="123456")
    header_blob = f"Authorization: Bearer {token1}\nSet-Cookie: auth={token2}; Path=/"

    findings = auditor.extract_and_audit(header_blob)
    assert len(findings) >= 2


# ==============================================================================
# 4. CLOUD METADATA SERVICE (IMDS) TESTS
# ==============================================================================


def test_imds_response_content_leak() -> None:
    """Test detection of leaked AWS role credential ASIA key in response bodies."""
    auditor = CloudMetadataAuditor()
    leaked_body = """
    Debug Exception Trace:
    {
        "Code": "Success",
        "LastUpdated": "2026-10-06T12:00:00Z",
        "AccessKeyId": "ASIAIOSFODNN7EXAMPLE",
        "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "Token": "AQoDYXdzEJr111..."
    }
    """
    findings = auditor.audit_response_content("https://api.example.com/debug", leaked_body)
    assert len(findings) >= 1
    assert findings[0].provider == CloudProvider.AWS
    assert findings[0].severity == RiskSeverity.CRITICAL


@pytest.mark.asyncio
async def test_imds_ssrf_parameter_probing() -> None:
    """Test detecting SSRF vector reflecting AWS IMDS endpoint."""

    def handler(request: httpx.Request) -> httpx.Response:
        url_param = request.url.params.get("url")
        if url_param and "169.254.169.254" in url_param:
            return httpx.Response(200, text="ami-id\ninstance-id\nlocal-ipv4\n")
        return httpx.Response(200, text="Normal content")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        auditor = CloudMetadataAuditor()
        findings = await auditor.audit_ssrf_parameters(
            "https://app.target.com/fetch?url=https://legit.com", client
        )

    assert len(findings) >= 1
    assert findings[0].finding_type == CloudFindingType.IMDS_METADATA_EXPOSURE
    assert "SSRF" in findings[0].title


# ==============================================================================
# 5. ASYNC CLOUD AUDITOR INTEGRATION ENGINE
# ==============================================================================


@pytest.mark.asyncio
async def test_async_cloud_auditor_engine() -> None:
    """Test unified execution of AsyncCloudAuditor engine with all modules."""
    test_jwt = make_jwt({"alg": "none"}, {"sub": "root"})

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        engine = AsyncCloudAuditor()
        report = await engine.audit(
            target="target-app.internal",
            client=client,
            jwt_tokens=[test_jwt],
            check_buckets=True,
            check_containers=True,
            check_imds=False,
        )

    assert report.target == "target-app.internal"
    assert report.probed_buckets_count > 0
    assert len(report.jwt_findings) >= 1
    assert report.total_findings_count >= 1

    # Verify to_web_finding conversion
    web_finding = report.all_findings[0].to_web_finding()
    assert web_finding.owasp_tag == "A05:2021-Security Misconfiguration"
    assert web_finding.id is not None


# ==============================================================================
# 6. CLI COMMAND EXECUTION TESTS
# ==============================================================================


def test_cli_cloud_help() -> None:
    """Test CLI --help for cloud subcommand."""
    result = runner.invoke(app, ["cloud", "--help"])
    assert result.exit_code == 0
    assert "audit" in result.stdout
    assert "jwt" in result.stdout


def test_cli_cloud_jwt_command() -> None:
    """Test running 'netspecter cloud jwt <TOKEN>'."""
    vulnerable_token = make_jwt({"alg": "none"}, {"admin": True})
    result = runner.invoke(app, ["cloud", "jwt", vulnerable_token])
    assert result.exit_code == 0
    assert "none" in result.stdout.lower() or "vulnerabilities" in result.stdout.lower()


def test_cli_cloud_audit_command() -> None:
    """Test running 'netspecter cloud audit' with flags."""
    result = runner.invoke(
        app,
        [
            "cloud",
            "audit",
            "example.com",
            "--no-buckets",
            "--no-containers",
            "--no-imds",
            "--no-devops",
            "--no-serverless",
        ],
    )
    assert result.exit_code == 0
    assert "NetSpecter Cloud & Container Audit" in result.stdout


# ==============================================================================
# 7. DEVOPS & CONTROL PLANE AUDITOR TESTS
# ==============================================================================


@pytest.mark.asyncio
async def test_devops_consul_detection() -> None:
    """Test detection of unauthenticated HashiCorp Consul API on port 8500."""
    from netspecter.cloud.devops import DevOpsAuditor

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.port == 8500 and request.url.path == "/v1/status/leader":
            return httpx.Response(200, text='"10.0.1.50:8300"')
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        auditor = DevOpsAuditor()
        findings = await auditor.audit("cluster.corp.internal", client=client)

    assert len(findings) >= 1
    consul_f = next(f for f in findings if f.provider == CloudProvider.HASHICORP)
    assert "Consul" in consul_f.title
    assert consul_f.severity == RiskSeverity.CRITICAL
    assert "10.0.1.50:8300" in consul_f.evidence


@pytest.mark.asyncio
async def test_devops_jenkins_script_console_detection() -> None:
    """Test detection of Jenkins unauthenticated Groovy Script Console RCE."""
    from netspecter.cloud.devops import DevOpsAuditor

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.port in (8080, 8443) and request.url.path == "/script":
            return httpx.Response(
                200,
                text="<html><title>Script Console [Jenkins]</title>Type in a Groovy script to execute.</html>",
            )
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        auditor = DevOpsAuditor()
        findings = await auditor.audit("ci.corp.internal", client=client)

    assert len(findings) >= 1
    jenkins_f = next(f for f in findings if f.provider == CloudProvider.JENKINS)
    assert "Script Console" in jenkins_f.title
    assert jenkins_f.severity == RiskSeverity.CRITICAL


@pytest.mark.asyncio
async def test_devops_spring_boot_actuator_env_detection() -> None:
    """Test detection of Spring Boot Actuator /actuator/env credential leak."""
    from netspecter.cloud.devops import DevOpsAuditor

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/actuator/env":
            return httpx.Response(
                200,
                text='{"activeProfiles":["prod"],"propertySources":[{"name":"systemEnvironment","properties":{"DB_PASSWORD":{"value":"secret123"}}}]}',
            )
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        auditor = DevOpsAuditor()
        findings = await auditor.audit("api.corp.internal", client=client)

    assert len(findings) >= 1
    spring_f = next(f for f in findings if f.provider == CloudProvider.SPRING_BOOT)
    assert "Spring Boot" in spring_f.title
    assert spring_f.severity == RiskSeverity.CRITICAL


# ==============================================================================
# 8. SERVERLESS & CLOUD FUNCTION AUDITOR TESTS
# ==============================================================================


def test_serverless_candidate_generation() -> None:
    """Test generation of candidate serverless function URLs."""
    from netspecter.cloud.serverless import ServerlessAuditor

    candidates = ServerlessAuditor.generate_candidate_names("https://api.fintech-app.com")
    assert "fintech-app" in candidates
    assert "api-fintech-app" in candidates or "fintech-app-api" in candidates
    assert "auth-fintech-app" in candidates or "fintech-app-auth" in candidates


@pytest.mark.asyncio
async def test_serverless_aws_lambda_url_detection() -> None:
    """Test detection of unauthenticated AWS Lambda Function URL."""
    from netspecter.cloud.serverless import ServerlessAuditor

    def handler(request: httpx.Request) -> httpx.Response:
        if "on.aws" in str(request.url):
            return httpx.Response(
                200,
                text='{"status":"ok","lambda_invoked":true}',
                headers={"access-control-allow-origin": "*"},
            )
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        auditor = ServerlessAuditor()
        findings = await auditor.audit(
            "target-service", client=client, custom_candidates=["target-service"]
        )

    assert len(findings) >= 1
    lambda_f = next(f for f in findings if f.provider == CloudProvider.AWS)
    assert "Lambda Function URL" in lambda_f.title
    assert lambda_f.finding_type == CloudFindingType.SERVERLESS_FUNCTION_MISCONFIG
    assert "CORS policy allows wildcard" in lambda_f.description


@pytest.mark.asyncio
async def test_serverless_azure_kudu_detection() -> None:
    """Test detection of exposed Azure App Service SCM / Kudu console."""
    from netspecter.cloud.serverless import ServerlessAuditor

    def handler(request: httpx.Request) -> httpx.Response:
        if "scm.azurewebsites.net" in str(request.url):
            return httpx.Response(200, text='{"version":"100.0.1234.56"}')
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        auditor = ServerlessAuditor()
        findings = await auditor.audit(
            "my-cloud-app", client=client, custom_candidates=["my-cloud-app"]
        )

    assert len(findings) >= 1
    kudu_f = next(f for f in findings if "Kudu" in f.title)
    assert kudu_f.provider == CloudProvider.AZURE
    assert kudu_f.severity == RiskSeverity.CRITICAL
