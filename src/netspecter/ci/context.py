"""
NetSpecter CI/CD Environment Detector.
Automatically identifies continuous integration platforms (GitHub Actions, GitLab CI,
Jenkins, Azure DevOps, CircleCI) and extracts commit, branch, PR, and runtime metadata.
"""

from __future__ import annotations

import os
import re
from enum import StrEnum

from pydantic import BaseModel


class CiProvider(StrEnum):
    """Supported continuous integration and automation providers."""

    GITHUB_ACTIONS = "github_actions"
    GITLAB_CI = "gitlab_ci"
    JENKINS = "jenkins"
    AZURE_PIPELINES = "azure_pipelines"
    AZURE_DEVOPS = "azure_pipelines"
    CIRCLECI = "circleci"
    BITBUCKET = "bitbucket"
    LOCAL = "local"


CIPlatform = CiProvider


class CiContext(BaseModel):
    """Runtime metadata describing the CI/CD execution environment."""

    provider: CiProvider = CiProvider.LOCAL
    is_ci: bool = False
    repository: str | None = None
    branch: str | None = None
    commit_sha: str | None = None
    pull_request_number: int | None = None
    actor: str | None = None
    build_url: str | None = None
    job_id: str | None = None
    step_summary_file: str | None = None

    @property
    def platform(self) -> CiProvider:
        return self.provider

    @property
    def is_pull_request(self) -> bool:
        return self.pull_request_number is not None

    @property
    def is_pr(self) -> bool:
        return self.is_pull_request

    @property
    def pr_number(self) -> int | None:
        return self.pull_request_number

    @property
    def pr_id(self) -> int | None:
        return self.pull_request_number

    @property
    def repo(self) -> str | None:
        return self.repository

    @property
    def build_id(self) -> str | None:
        return self.job_id

    @property
    def run_id(self) -> str | None:
        return self.job_id


CIContext = CiContext


def detect_ci_context(env: dict[str, str] | None = None) -> CiContext:
    """
    Inspects environment variables to detect the running CI provider and context.
    Pass a custom dictionary for deterministic testing or leave None to use os.environ.
    """
    e = env if env is not None else dict(os.environ)

    # 1. GitHub Actions
    if e.get("GITHUB_ACTIONS") == "true":
        repo = e.get("GITHUB_REPOSITORY")
        server_url = e.get("GITHUB_SERVER_URL", "https://github.com")
        run_id = e.get("GITHUB_RUN_ID")
        build_url = f"{server_url}/{repo}/actions/runs/{run_id}" if repo and run_id else None

        # Determine branch or PR number
        ref = e.get("GITHUB_REF", "")
        pr_number = None
        pr_match = re.search(r"refs/pull/(\d+)/", ref)
        if pr_match:
            pr_number = int(pr_match.group(1))

        branch = e.get("GITHUB_HEAD_REF") or e.get("GITHUB_REF_NAME")

        return CiContext(
            provider=CiProvider.GITHUB_ACTIONS,
            is_ci=True,
            repository=repo,
            branch=branch,
            commit_sha=e.get("GITHUB_SHA"),
            pull_request_number=pr_number,
            actor=e.get("GITHUB_ACTOR"),
            build_url=build_url,
            job_id=e.get("GITHUB_RUN_ID") or e.get("GITHUB_JOB"),
            step_summary_file=e.get("GITHUB_STEP_SUMMARY"),
        )

    # 2. GitLab CI
    if e.get("GITLAB_CI") == "true":
        pr_raw = e.get("CI_MERGE_REQUEST_IID")
        pr_num = int(pr_raw) if pr_raw and pr_raw.isdigit() else None

        return CiContext(
            provider=CiProvider.GITLAB_CI,
            is_ci=True,
            repository=e.get("CI_PROJECT_PATH"),
            branch=e.get("CI_COMMIT_REF_NAME"),
            commit_sha=e.get("CI_COMMIT_SHA"),
            pull_request_number=pr_num,
            actor=e.get("GITLAB_USER_LOGIN"),
            build_url=e.get("CI_PIPELINE_URL"),
            job_id=e.get("CI_PIPELINE_ID") or e.get("CI_JOB_ID"),
        )

    # 3. Azure DevOps
    if e.get("TF_BUILD") == "True":
        pr_raw = e.get("SYSTEM_PULLREQUEST_PULLREQUESTNUMBER")
        pr_num = int(pr_raw) if pr_raw and pr_raw.isdigit() else None

        return CiContext(
            provider=CiProvider.AZURE_PIPELINES,
            is_ci=True,
            repository=e.get("BUILD_REPOSITORY_NAME"),
            branch=e.get("BUILD_SOURCEBRANCHNAME"),
            commit_sha=e.get("BUILD_SOURCEVERSION"),
            pull_request_number=pr_num,
            actor=e.get("BUILD_REQUESTEDFOR"),
            build_url=e.get("BUILD_BUILDURI"),
            job_id=e.get("BUILD_BUILDID"),
        )

    # 4. Jenkins
    if "JENKINS_URL" in e:
        return CiContext(
            provider=CiProvider.JENKINS,
            is_ci=True,
            repository=e.get("JOB_NAME"),
            branch=e.get("GIT_BRANCH"),
            commit_sha=e.get("GIT_COMMIT"),
            actor=e.get("BUILD_USER"),
            build_url=e.get("BUILD_URL"),
            job_id=e.get("BUILD_NUMBER"),
        )

    # 5. CircleCI
    if e.get("CIRCLECI") == "true":
        pr_num = None
        pr_url = e.get("CIRCLE_PULL_REQUEST", "")
        if pr_url:
            m = re.search(r"/pull/(\d+)", pr_url)
            if m:
                pr_num = int(m.group(1))

        return CiContext(
            provider=CiProvider.CIRCLECI,
            is_ci=True,
            repository=f"{e.get('CIRCLE_PROJECT_USERNAME')}/{e.get('CIRCLE_PROJECT_REPONAME')}",
            branch=e.get("CIRCLE_BRANCH"),
            commit_sha=e.get("CIRCLE_SHA1"),
            pull_request_number=pr_num,
            actor=e.get("CIRCLE_USERNAME"),
            build_url=e.get("CIRCLE_BUILD_URL"),
            job_id=e.get("CIRCLE_BUILD_NUM"),
        )

    # 6. Generic CI fallback or Local
    is_generic_ci = any(
        k in e for k in ("CI", "CONTINUOUS_INTEGRATION", "BITBUCKET_BUILD_NUMBER")
    )
    return CiContext(
        provider=CiProvider.BITBUCKET if "BITBUCKET_BUILD_NUMBER" in e else CiProvider.LOCAL,
        is_ci=is_generic_ci,
        commit_sha=e.get("GIT_COMMIT") or e.get("BITBUCKET_COMMIT"),
        branch=e.get("GIT_BRANCH") or e.get("BITBUCKET_BRANCH"),
    )
