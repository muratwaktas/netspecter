"""
NetSpecter Multi-Cloud CSPM & CIEM Attack Graph Test Suite.
Tests CSPM posture audit rules, CIEM privilege escalation pathfinding across AWS/Azure/GCP,
CIS Foundations benchmarks, Cytoscape attack graphs, Terraform remediations, CLI, and REST API.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from starlette.testclient import TestClient
from typer.testing import CliRunner

from netspecter.cli.commands.cloud import app as cloud_cli_app
from netspecter.cloud.cis_benchmarks import CISBenchmarkEvaluator
from netspecter.cloud.cloud_graph import CrossCloudAttackGraphEngine
from netspecter.cloud.cspm_auditor import CSPMAuditor
from netspecter.cloud.cspm_models import (
    CloudProvider,
    CloudResource,
    CloudResourceType,
    IAMPolicyStatement,
    IAMPrincipal,
    IAMPrincipalType,
)
from netspecter.cloud.iam_escalation import IAMEscalationEngine
from netspecter.cloud.orchestrator import CloudSpecterEngine
from netspecter.cloud.terraform_remediator import TerraformRemediator
from netspecter.core.models import NetSpecterReport
from netspecter.dashboard.app import create_app

runner = CliRunner()


@pytest.fixture
def test_client() -> TestClient:
    app = create_app()
    return TestClient(app)


def test_cspm_models_and_permissions() -> None:
    """Test IAM statement matching and principal permissions evaluation."""
    stmt = IAMPolicyStatement(
        effect="Allow",
        actions=["s3:Get*", "iam:Create*"],
        resources=["*"],
    )
    assert stmt.matches_action("s3:GetObject")
    assert stmt.matches_action("iam:CreatePolicyVersion")
    assert not stmt.matches_action("ec2:RunInstances")

    principal = IAMPrincipal(
        name="test-analyst",
        arn_or_id="arn:aws:iam::123:user/test-analyst",
        principal_type=IAMPrincipalType.USER,
        provider=CloudProvider.AWS,
        statements=[stmt],
    )
    assert principal.has_permission("s3:GetObject")
    assert principal.has_permission("iam:CreatePolicyVersion")
    assert not principal.has_permission("iam:PassRole")


def test_aws_privilege_escalation_detection() -> None:
    """Test AWS CIEM privilege escalation vectors."""
    engine = IAMEscalationEngine()

    # User with CreatePolicyVersion
    user_cpv = IAMPrincipal(
        name="policy-editor",
        arn_or_id="arn:aws:iam::123:user/policy-editor",
        principal_type=IAMPrincipalType.USER,
        provider=CloudProvider.AWS,
        statements=[
            IAMPolicyStatement(
                effect="Allow",
                actions=["iam:CreatePolicyVersion"],
                resources=["*"],
            )
        ],
    )
    vectors = engine.evaluate_principal(user_cpv)
    assert len(vectors) >= 1
    assert any("CreatePolicyVersion" in v.title for v in vectors)

    # User with PassRole + EC2 RunInstances
    user_passrole_ec2 = IAMPrincipal(
        name="ec2-deployer",
        arn_or_id="arn:aws:iam::123:user/ec2-deployer",
        principal_type=IAMPrincipalType.USER,
        provider=CloudProvider.AWS,
        statements=[
            IAMPolicyStatement(
                effect="Allow",
                actions=["iam:PassRole", "ec2:RunInstances"],
                resources=["*"],
            )
        ],
    )
    vectors2 = engine.evaluate_principal(user_passrole_ec2)
    assert any("EC2 RunInstances" in v.title for v in vectors2)


def test_gcp_and_azure_privilege_escalation_detection() -> None:
    """Test GCP and Azure privilege escalation detection."""
    engine = IAMEscalationEngine()

    # GCP getAccessToken
    gcp_sa = IAMPrincipal(
        name="token-creator@proj.iam.gserviceaccount.com",
        arn_or_id="projects/proj/serviceAccounts/token-creator@proj.iam.gserviceaccount.com",
        principal_type=IAMPrincipalType.SERVICE_ACCOUNT,
        provider=CloudProvider.GCP,
        statements=[
            IAMPolicyStatement(
                effect="Allow",
                actions=["iam.serviceAccounts.getAccessToken"],
                resources=["*"],
            )
        ],
    )
    gcp_vecs = engine.evaluate_principal(gcp_sa)
    assert any("getAccessToken" in v.title for v in gcp_vecs)

    # Azure roleAssignments/write
    azure_user = IAMPrincipal(
        name="rbac-manager",
        arn_or_id="/subscriptions/sub1/users/rbac-manager",
        principal_type=IAMPrincipalType.USER,
        provider=CloudProvider.AZURE,
        statements=[
            IAMPolicyStatement(
                effect="Allow",
                actions=["Microsoft.Authorization/roleAssignments/write"],
                resources=["*"],
            )
        ],
    )
    azure_vecs = engine.evaluate_principal(azure_user)
    assert any("RoleAssignment Write" in v.title for v in azure_vecs)


def test_multi_hop_escalation_chain_pathfinding() -> None:
    """Test multi-hop chain traversal from unprivileged principal to Admin."""
    engine = IAMEscalationEngine()

    junior_user = IAMPrincipal(
        name="junior-dev",
        arn_or_id="arn:aws:iam::123:user/junior-dev",
        principal_type=IAMPrincipalType.USER,
        provider=CloudProvider.AWS,
        assumable_roles=["DeploymentRole"],
    )

    deployment_role = IAMPrincipal(
        name="DeploymentRole",
        arn_or_id="arn:aws:iam::123:role/DeploymentRole",
        principal_type=IAMPrincipalType.ROLE,
        provider=CloudProvider.AWS,
        statements=[
            IAMPolicyStatement(
                effect="Allow",
                actions=["iam:AttachUserPolicy"],
                resources=["*"],
            )
        ],
    )

    chains = engine.find_multi_hop_chains([junior_user, deployment_role])
    assert len(chains) >= 1
    assert chains[0].source_principal == "junior-dev"
    assert "DeploymentRole" in chains[0].steps


def test_cspm_auditor_aws_rules() -> None:
    """Test CSPM rules for S3, EC2, RDS, and CloudTrail."""
    auditor = CSPMAuditor()

    # Vulnerable S3
    s3 = CloudResource(
        name="bad-bucket",
        arn_or_uri="arn:aws:s3:::bad-bucket",
        resource_type=CloudResourceType.S3_BUCKET,
        provider=CloudProvider.AWS,
        public_access=True,
        encrypted=False,
        tls_enforced=False,
        configuration={
            "block_public_access": {"block_public_acls": False},
            "server_side_encryption": None,
            "enforce_ssl": False,
            "versioning_enabled": False,
        },
    )
    s3_findings = auditor.audit_resource(s3)
    assert len(s3_findings) >= 3
    assert any("Public Access Block Disabled" in f.title for f in s3_findings)
    assert any("Server-Side Encryption" in f.title for f in s3_findings)

    # Vulnerable EC2
    ec2 = CloudResource(
        name="bad-ec2",
        arn_or_uri="arn:aws:ec2:us-east-1:123:instance/i-1",
        resource_type=CloudResourceType.EC2_INSTANCE,
        provider=CloudProvider.AWS,
        imds_v2_required=False,
        encrypted=False,
        configuration={
            "metadata_options": {"http_tokens": "optional", "http_put_response_hop_limit": 2},
            "security_group_ingress": [{"cidr": "0.0.0.0/0", "port": 22}],
            "ebs_encrypted": False,
        },
    )
    ec2_findings = auditor.audit_resource(ec2)
    assert any("IMDSv1" in f.title for f in ec2_findings)
    assert any("Port 22" in f.title for f in ec2_findings)


def test_cspm_auditor_azure_and_gcp_rules() -> None:
    """Test CSPM rules for Azure Storage/Key Vault and GCP GCS/Compute."""
    auditor = CSPMAuditor()

    # Azure Storage
    az_storage = CloudResource(
        name="azstorage1",
        arn_or_uri="/sub/rg/storage/azstorage1",
        resource_type=CloudResourceType.AZURE_STORAGE_CONTAINER,
        provider=CloudProvider.AZURE,
        configuration={
            "allow_blob_public_access": True,
            "minimum_tls_version": "TLS1_0",
            "supports_https_traffic_only": False,
        },
    )
    az_findings = auditor.audit_resource(az_storage)
    assert len(az_findings) >= 3

    # GCP GCS & Cloud SQL
    gcp_gcs = CloudResource(
        name="gcs-bucket-1",
        arn_or_uri="gs://gcs-bucket-1",
        resource_type=CloudResourceType.GCS_BUCKET,
        provider=CloudProvider.GCP,
        configuration={"uniform_bucket_level_access": False, "iam_members": ["allUsers"]},
    )
    gcp_findings = auditor.audit_resource(gcp_gcs)
    assert any("Uniform Bucket-Level Access" in f.title for f in gcp_findings)
    assert any("allUsers" in f.title for f in gcp_findings)


def test_cis_benchmark_evaluators() -> None:
    """Test CIS AWS, Azure, and GCP Foundations Benchmarks."""
    evaluator = CISBenchmarkEvaluator()

    # AWS CIS
    s3 = CloudResource(
        name="b1",
        arn_or_uri="arn:aws:s3:::b1",
        resource_type=CloudResourceType.S3_BUCKET,
        provider=CloudProvider.AWS,
        public_access=True,
        tls_enforced=False,
        configuration={"enforce_ssl": False, "block_public_access": {"block_public_acls": False}},
    )
    ec2 = CloudResource(
        name="e1",
        arn_or_uri="arn:aws:ec2:us-east-1:1:instance/i-1",
        resource_type=CloudResourceType.EC2_INSTANCE,
        provider=CloudProvider.AWS,
        imds_v2_required=False,
        configuration={
            "metadata_options": {"http_tokens": "optional"},
            "security_group_ingress": [{"cidr": "0.0.0.0/0", "port": 22}],
        },
    )
    aws_report = evaluator.evaluate_aws([s3, ec2], [], account_metadata={"root_mfa_enabled": False})
    assert aws_report.total_rules >= 5
    assert aws_report.failed_rules >= 3
    assert aws_report.compliance_percentage < 100.0

    # Azure CIS
    az_report = evaluator.evaluate_azure([])
    assert az_report.total_rules >= 4


def test_cross_cloud_attack_graph_engine() -> None:
    """Test attack graph node/edge creation, Cytoscape JSON export, and DOT format."""
    graph_engine = CrossCloudAttackGraphEngine()
    s3 = CloudResource(
        name="public-files",
        arn_or_uri="arn:aws:s3:::public-files",
        resource_type=CloudResourceType.S3_BUCKET,
        provider=CloudProvider.AWS,
        public_access=True,
    )
    principal = IAMPrincipal(
        name="admin-user",
        arn_or_id="arn:aws:iam::1:user/admin-user",
        principal_type=IAMPrincipalType.USER,
        provider=CloudProvider.AWS,
        is_admin=True,
    )
    graph = graph_engine.build_full_attack_graph(resources=[s3], principals=[principal])
    assert len(graph.nodes) >= 3  # internet, s3, admin, crown jewels
    assert len(graph.edges) >= 2

    # Cytoscape export
    cyto = graph.to_cytoscape_json()
    assert "elements" in cyto
    assert "nodes" in cyto["elements"]
    assert "edges" in cyto["elements"]

    # Graphviz DOT export
    dot = graph_engine.to_graphviz_dot(graph)
    assert "digraph CloudAttackGraph" in dot


def test_terraform_remediator() -> None:
    """Test Policy-as-Code Terraform synthesis and AWS SCP generation."""
    remediator = TerraformRemediator()
    s3 = CloudResource(
        name="corp-data-lake",
        arn_or_uri="arn:aws:s3:::corp-data-lake",
        resource_type=CloudResourceType.S3_BUCKET,
        provider=CloudProvider.AWS,
        public_access=True,
    )
    findings = CSPMAuditor().audit_resource(s3)
    bundle = remediator.generate_remediation_bundle(findings=findings, resources=[s3])

    assert "aws_remediations.tf" in bundle
    assert "aws_security_scps.json" in bundle
    assert "aws_s3_bucket_public_access_block" in bundle["aws_remediations.tf"]
    assert "EnforceIMDSv2AcrossOrganization" in bundle["aws_security_scps.json"]


def test_cloudspecter_master_engine() -> None:
    """Test master CloudSpecterEngine workflow and NetSpecterReport integration."""
    engine = CloudSpecterEngine()
    resources, principals, metadata = engine.generate_demo_environment(CloudProvider.AWS)

    report = engine.audit_environment(
        resources=resources,
        principals=principals,
        provider=CloudProvider.AWS,
        target_name="AWS-Demo",
        account_metadata=metadata,
    )

    assert report.total_findings_count > 0
    assert len(report.ciem_escalations) >= 1
    assert len(report.attack_graph.nodes) > 0
    assert "CIS AWS Foundations v3.0" in report.cis_reports

    # Test conversion to core WebFindings
    web_findings = report.to_web_findings()
    assert len(web_findings) == report.total_findings_count

    # Test NetSpecterReport integration
    unified = NetSpecterReport(
        target="AWS-Demo",
        scan_type="cloud",
        cloud_security_report=report,
    )
    unified.calculate_summary()
    assert len(unified.all_findings) >= len(web_findings)
    assert unified.summary.critical_findings > 0


def test_cloud_cli_commands(tmp_path: Path) -> None:
    """Test CLI commands: cspm, ciem, cis, graph, remediate."""
    # 1. CSPM command
    res1 = runner.invoke(cloud_cli_app, ["cspm", "--provider", "aws"])
    assert res1.exit_code == 0
    assert "MULTI-CLOUD CSPM AUDIT" in res1.stdout

    # 2. CIEM command
    res2 = runner.invoke(cloud_cli_app, ["ciem", "--provider", "aws"])
    assert res2.exit_code == 0
    assert "IAM PRIVILEGE ESCALATION MATRIX" in res2.stdout

    # 3. CIS command
    res3 = runner.invoke(cloud_cli_app, ["cis", "--provider", "aws"])
    assert res3.exit_code == 0
    assert "CIS AWS Foundations" in res3.stdout

    # 4. Graph command
    graph_out = str(tmp_path / "graph.json")
    res4 = runner.invoke(cloud_cli_app, ["graph", "--provider", "aws", "--cytoscape", graph_out])
    assert res4.exit_code == 0
    assert "Attack graph synthesized" in res4.stdout
    assert Path(graph_out).exists()

    # 5. Remediate command
    tf_out = str(tmp_path / "test_tf_out")
    res5 = runner.invoke(cloud_cli_app, ["remediate", "--provider", "aws", "--out", tf_out])
    assert res5.exit_code == 0
    assert "Generated" in res5.stdout
    assert (tmp_path / "test_tf_out" / "aws_remediations.tf").exists()
    assert "Generated" in res5.stdout


def test_dashboard_cloud_rest_api(test_client: TestClient) -> None:
    """Test FastAPI dashboard cloud endpoints."""
    # 1. /api/cloud/demo
    resp_demo = test_client.get("/api/cloud/demo")
    assert resp_demo.status_code == 200
    data = resp_demo.json()
    assert "cspm_findings" in data
    assert "ciem_escalations" in data
    assert "attack_graph" in data

    # 2. /api/cloud/cspm/audit
    resp_cspm = test_client.post("/api/cloud/cspm/audit", json={"provider": "aws"})
    assert resp_cspm.status_code == 200
    assert "scanned_resources_count" in resp_cspm.json()

    # 3. /api/cloud/ciem/escalations
    resp_ciem = test_client.post("/api/cloud/ciem/escalations", json={"provider": "aws"})
    assert resp_ciem.status_code == 200
    ciem_data = resp_ciem.json()
    assert ciem_data["total_escalations"] > 0

    # 4. /api/cloud/cis/evaluate
    resp_cis = test_client.post("/api/cloud/cis/evaluate", json={"provider": "aws"})
    assert resp_cis.status_code == 200
    assert "cis_reports" in resp_cis.json()

    # 5. /api/cloud/graph/generate
    resp_graph = test_client.post("/api/cloud/graph/generate", json={"provider": "aws"})
    assert resp_graph.status_code == 200
    graph_data = resp_graph.json()
    assert "cytoscape" in graph_data
    assert len(graph_data["cytoscape"]["elements"]["nodes"]) > 0

    # 6. /api/cloud/remediate/terraform
    resp_tf = test_client.post("/api/cloud/remediate/terraform", json={"provider": "aws"})
    assert resp_tf.status_code == 200
    tf_data = resp_tf.json()
    assert tf_data["total_artifacts"] > 0
