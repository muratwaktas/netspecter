"""
NetSpecter Autonomous Remediation Models.
Defines data structures for machine-executable patches, IaC templates, configuration fixes,
and Ansible playbooks generated autonomously from scan findings.
"""

from __future__ import annotations

from enum import StrEnum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


class PatchType(StrEnum):
    """Categorization of generated remediation artifacts."""

    BASH_SCRIPT = "bash_script"
    ANSIBLE_PLAYBOOK = "ansible_playbook"
    CONFIG_SNIPPET = "config_snippet"
    DOCKER_OVERLAY = "docker_overlay"
    TERRAFORM = "terraform"
    SURICATA_RULE = "suricata_rule"
    SIGMA_RULE = "sigma_rule"
    PYTHON_GUARDRAIL = "python_guardrail"
    DNS_POLICY = "dns_policy"


class RemediationPatch(BaseModel):
    """Machine-executable or drop-in remediation artifact for a specific security finding."""

    model_config = ConfigDict(extra="allow")

    patch_id: str = Field(default_factory=lambda: f"patch-{uuid4().hex[:8]}")
    finding_id: str = ""
    cve_id: str | None = None
    title: str
    target_technology: str
    patch_type: PatchType = PatchType.BASH_SCRIPT
    file_name: str
    content: str
    instructions: str = ""
    verification_command: str = ""
    safe_rollback: str = ""


class RemediationBundle(BaseModel):
    """Consolidated remediation package containing all patches for an assessment target."""

    model_config = ConfigDict(extra="allow")

    target: str
    total_patches: int = 0
    patches: list[RemediationPatch] = Field(default_factory=list)
    ansible_playbook: str | None = None
    summary: str = ""
