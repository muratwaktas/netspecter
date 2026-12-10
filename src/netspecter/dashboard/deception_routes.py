"""
NetSpecter Dashboard Active Cyber Deception Grid REST API Routes.
Exposes canary token synthesis, forensic breadcrumb management, honeypot listeners,
and zero-false-positive intrusion alerts to the Web SOC Dashboard.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel

from netspecter.deception import (
    CanaryTokenGenerator,
    DeceptionSpecterEngine,
    HoneypotListener,
)

logger = logging.getLogger(__name__)

deception_router = APIRouter(
    prefix="/api/deception", tags=["Cyber Deception & Canary Defense Grid"]
)


class BuildGridRequest(BaseModel):
    """Request payload to construct or refresh a deception grid."""

    target: str = "internal.corp"
    callback_host: str = "traps.netspecter.corp"
    honeypot_host: str = "honeypot.internal.corp"
    script_platform: str = "linux"


class CreateTokenRequest(BaseModel):
    """Request payload to synthesize a single canary token."""

    token_type: str = "aws"  # aws, web, dns, db, ad, file, ssh
    name: str = "canary-token"
    callback_host: str = "traps.netspecter.corp"


class SimulateTriggerRequest(BaseModel):
    """Request payload to simulate adversary interaction with a canary token."""

    target: str = "internal.corp"
    token_id_or_name: str = "prod-backup"
    source_ip: str = "198.51.100.44"
    user_agent: str = "aws-cli/2.15.15 Python/3.11.8"
    request_data: str | None = None
    auto_contain: bool = True


@deception_router.get("/overview")
async def get_deception_overview() -> dict[str, Any]:
    """Retrieve cataloged honeypots and available canary trap types."""
    honeypots = HoneypotListener.get_builtin_honeypot_services()
    return {
        "status": "operational",
        "supported_token_types": [
            "AWS_KEY",
            "WEB_ENDPOINT",
            "DNS_TOKEN",
            "DATABASE_ROW",
            "AD_USER",
            "FILE_DOCUMENT",
            "SSH_KEY",
        ],
        "default_honeypots": [h.model_dump(mode="json") for h in honeypots],
        "false_positive_rate": "0.0%",
        "automated_containment_ready": True,
    }


@deception_router.post("/grid")
async def build_grid(request: BuildGridRequest) -> dict[str, Any]:
    """Construct an active deception grid with canary tokens, breadcrumbs, and seeding scripts."""
    rep = DeceptionSpecterEngine.build_deception_grid(
        target=request.target,
        callback_host=request.callback_host,
        honeypot_host=request.honeypot_host,
        script_platform=request.script_platform,
    )
    return rep.model_dump(mode="json")


@deception_router.get("/honeypots")
async def list_honeypot_services() -> dict[str, Any]:
    """List low-interaction decoy honeypot services."""
    honeypots = HoneypotListener.get_builtin_honeypot_services()
    return {
        "total_honeypots": len(honeypots),
        "honeypots": [h.model_dump(mode="json") for h in honeypots],
    }


@deception_router.post("/create-token")
async def create_canary_token(request: CreateTokenRequest) -> dict[str, Any]:
    """Synthesize a standalone canary token."""
    t_type = request.token_type.lower()
    artifact_payload: str | None = None

    if t_type == "aws":
        tok = CanaryTokenGenerator.create_aws_key(
            name=request.name, callback_host=request.callback_host
        )
    elif t_type == "web":
        tok = CanaryTokenGenerator.create_web_endpoint(
            endpoint_path=f"/admin/{request.name}", callback_host=request.callback_host
        )
    elif t_type == "dns":
        tok = CanaryTokenGenerator.create_dns_token(
            subdomain_prefix=request.name, callback_domain=request.callback_host
        )
    elif t_type == "db":
        tok, artifact_payload = CanaryTokenGenerator.create_database_record(
            table_name="users", callback_host=request.callback_host
        )
    elif t_type == "ad":
        tok, artifact_payload = CanaryTokenGenerator.create_ad_honey_user(
            username=request.name, domain="corp.local", callback_host=request.callback_host
        )
    elif t_type == "file":
        tok, artifact_payload = CanaryTokenGenerator.create_file_canary(
            filename=f"{request.name}.env", callback_host=request.callback_host
        )
    else:
        tok, artifact_payload = CanaryTokenGenerator.create_ssh_key_trap(key_name=request.name)

    return {
        "token": tok.model_dump(mode="json"),
        "supplemental_artifact": artifact_payload,
    }


@deception_router.post("/simulate-trigger")
async def simulate_trigger(request: SimulateTriggerRequest) -> dict[str, Any]:
    """Simulate an attacker tripping a canary trap and trigger automated SOAR containment."""
    rep = DeceptionSpecterEngine.build_deception_grid(target=request.target)
    event = DeceptionSpecterEngine.simulate_canary_trigger(
        report=rep,
        token_id_or_name=request.token_id_or_name,
        source_ip=request.source_ip,
        user_agent=request.user_agent,
        request_data=request.request_data,
        auto_contain=request.auto_contain,
    )
    return {
        "event": event.model_dump(mode="json"),
        "grid_report": rep.model_dump(mode="json"),
        "containment_dispatched": event.containment_dispatched,
    }


@deception_router.get("/demo")
@deception_router.post("/demo")
async def generate_demo(request: BuildGridRequest | None = None) -> dict[str, Any]:
    """Generate a turnkey demo deception report with simulated adversary intrusions and SOAR containment."""
    target = request.target if request else "internal.corp"
    rep = DeceptionSpecterEngine.generate_demo_report(target=target)
    return rep.model_dump(mode="json")
