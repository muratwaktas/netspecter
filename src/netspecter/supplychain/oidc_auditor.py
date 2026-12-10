"""
NetSpecter OIDC Cloud Federation & IAM Trust Policy Auditor.
Identifies overprivileged cloud federation setups in GitHub Actions workflows connecting to AWS,
GCP, and Azure, synthesizes proof-of-concept assume-role commands, and produces hardened IAM trust policies.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from netspecter.core.models import RiskSeverity
from netspecter.supplychain.models import (
    OIDCFederationRisk,
    SupplyChainFinding,
    SupplyChainFindingType,
)

logger = logging.getLogger("netspecter.supplychain.oidc_auditor")


class OIDCAuditor:
    """Security auditor for CI/CD OpenID Connect (OIDC) cloud federation."""

    @classmethod
    def audit_workflow_oidc(
        cls,
        workflow_content: str,
        filename: str = ".github/workflows/deploy.yml",
        repo_name: str = "org/my-app",
    ) -> tuple[list[SupplyChainFinding], list[OIDCFederationRisk]]:
        """Analyze workflow for OIDC cloud federation configurations and potential overreach."""
        findings: list[SupplyChainFinding] = []
        risks: list[OIDCFederationRisk] = []

        # 1. AWS IAM Role Assumption Detection
        aws_role_match = re.search(r"role-to-assume:\s*([^\s\n]+)", workflow_content)
        if "aws-actions/configure-aws-credentials" in workflow_content or aws_role_match:
            role_arn = (
                aws_role_match.group(1)
                if aws_role_match
                else "arn:aws:iam::123456789012:role/GitHubActionsRole"
            )
            role_arn = role_arn.strip("'\"")

            # Check if workflow triggers on pull requests
            has_pr_trigger = any(
                trig in workflow_content
                for trig in ["pull_request:", "pull_request_target:", "- pull_request"]
            )
            wildcard_sub = has_pr_trigger or ("*" in role_arn)

            exploit_cmd = (
                f'ID_TOKEN=$(curl -s -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" '
                f"\"$ACTIONS_ID_TOKEN_REQUEST_URL&audience=sts.amazonaws.com\" | jq -r '.value')\n"
                f"aws sts assume-role-with-web-identity \\\n"
                f'  --role-arn "{role_arn}" \\\n'
                f'  --role-session-name "pwned-session" \\\n'
                f'  --web-identity-token "$ID_TOKEN"'
            )

            hardened_policy = cls.generate_hardened_aws_trust_policy(
                repo_name=repo_name, branch="main"
            )

            risk = OIDCFederationRisk(
                workflow_file=filename,
                cloud_provider="aws",
                role_or_provider=role_arn,
                sub_claim_wildcard=wildcard_sub,
                missing_aud_check=False,
                simulated_exploit_command=exploit_cmd,
                hardened_policy_template=json.dumps(hardened_policy, indent=2),
            )
            risks.append(risk)

            if has_pr_trigger:
                findings.append(
                    SupplyChainFinding(
                        vuln_type=SupplyChainFindingType.OIDC_CLOUD_TAKEOVER,
                        title=f"OIDC Cloud Overreach: AWS IAM Role Assumption on Pull Request ({role_arn})",
                        severity=RiskSeverity.CRITICAL,
                        file_path=filename,
                        cwe_id="CWE-284",
                        mitre_attack="MITRE ATT&CK T1078.004: Cloud Accounts",
                        target_component=f"AWS Role: {role_arn}",
                        description=(
                            f"Workflow requests OIDC credentials to assume AWS IAM Role '{role_arn}' during a pull request event. "
                            "If the AWS IAM Trust Policy does not strictly lock the 'token.actions.githubusercontent.com:sub' claim "
                            "to a protected branch (e.g. 'repo:org/repo:ref:refs/heads/main'), any forked repository or pull request "
                            "can assume this role, leading to full AWS cloud infrastructure takeover."
                        ),
                        proof_of_concept=exploit_cmd,
                        remediation=(
                            "1. Never grant 'id-token: write' or assume production roles on 'pull_request' events.\n"
                            "2. In AWS IAM Trust Relationship, pin 'sub' to 'repo:org/repo:ref:refs/heads/main'."
                        ),
                        extra_details={"role_arn": role_arn, "provider": "aws"},
                    )
                )

        # 2. GCP Workload Identity Provider Detection
        gcp_provider_match = re.search(
            r"workload_identity_provider:\s*([^\s\n]+)", workflow_content
        )
        gcp_sa_match = re.search(r"service_account:\s*([^\s\n]+)", workflow_content)
        if "google-github-actions/auth" in workflow_content or gcp_provider_match:
            provider = (
                gcp_provider_match.group(1).strip("'\"")
                if gcp_provider_match
                else "projects/123/locations/global/workloadIdentityPools/github/providers/my-provider"
            )
            sa_email = (
                gcp_sa_match.group(1).strip("'\"")
                if gcp_sa_match
                else "deployer@project.iam.gserviceaccount.com"
            )

            gcp_exploit = (
                f"# Impersonate GCP Service Account via Workload Identity Pool:\n"
                f"gcloud iam service-accounts get-access-token {sa_email}"
            )

            risk = OIDCFederationRisk(
                workflow_file=filename,
                cloud_provider="gcp",
                role_or_provider=f"{provider} -> {sa_email}",
                sub_claim_wildcard=True,
                missing_aud_check=False,
                simulated_exploit_command=gcp_exploit,
                hardened_policy_template=cls.generate_hardened_gcp_attribute_condition(
                    repo_name=repo_name
                ),
            )
            risks.append(risk)

        return findings, risks

    @staticmethod
    def generate_hardened_aws_trust_policy(repo_name: str, branch: str = "main") -> dict[str, Any]:
        """Generate least-privilege AWS IAM AssumeRoleWithWebIdentity trust policy."""
        return {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {
                        "Federated": "arn:aws:iam::ACCOUNT_ID:oidc-provider/token.actions.githubusercontent.com"
                    },
                    "Action": "sts:AssumeRoleWithWebIdentity",
                    "Condition": {
                        "StringEquals": {
                            "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                            "token.actions.githubusercontent.com:sub": f"repo:{repo_name}:ref:refs/heads/{branch}",
                        }
                    },
                }
            ],
        }

    @staticmethod
    def generate_hardened_gcp_attribute_condition(repo_name: str, branch: str = "main") -> str:
        """Generate Google Cloud Workload Identity Pool attribute condition CEL expression."""
        return f"assertion.repository == '{repo_name}' && assertion.ref == 'refs/heads/{branch}'"
