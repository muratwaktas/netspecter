"""
NetSpecter Universal SIEM & XDR Streamer.
Serializes security findings, vulnerabilities, and detection alerts into
Elastic Common Schema (ECS), Splunk HEC, Microsoft Sentinel CEF, and RFC 5424 Syslog,
providing high-throughput asynchronous streaming to enterprise SOC data lakes.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import httpx

from netspecter.core.models import RiskSeverity, WebFinding
from netspecter.soar.models import SiemFormat, SiemStreamLog

logger = logging.getLogger(__name__)


class SiemStreamer:
    """Universal SIEM / XDR event formatter and streaming engine."""

    SEVERITY_NUMERIC_MAP = {
        RiskSeverity.CRITICAL: 10,
        RiskSeverity.HIGH: 8,
        RiskSeverity.MEDIUM: 5,
        RiskSeverity.LOW: 2,
        RiskSeverity.INFO: 1,
    }

    CEF_SEVERITY_MAP = {
        RiskSeverity.CRITICAL: 10,
        RiskSeverity.HIGH: 8,
        RiskSeverity.MEDIUM: 5,
        RiskSeverity.LOW: 3,
        RiskSeverity.INFO: 1,
    }

    @classmethod
    def _normalize_finding(cls, item: WebFinding | dict[str, Any]) -> dict[str, Any]:
        """Extract a standard normalized dictionary from a WebFinding or raw dict."""
        if isinstance(item, WebFinding):
            sev_val = item.severity.value if hasattr(item.severity, "value") else str(item.severity)
            return {
                "id": item.id,
                "title": item.title,
                "severity": sev_val.upper(),
                "category": getattr(item, "category", "") or "Vulnerability",
                "url": item.url or "https://target.corp",
                "endpoint": item.endpoint or "/",
                "description": item.description or "",
                "impact": item.impact or "",
                "remediation": item.remediation or "",
                "cve_id": item.cve_id or item.cve or "",
                "cwe_id": getattr(item, "cwe_id", None) or "",
                "owasp_tag": getattr(item, "owasp_tag", None) or "",
            }
        elif isinstance(item, dict):
            sev_str = str(item.get("severity", "MEDIUM")).upper()
            return {
                "id": item.get("id") or f"FINDING-{uuid4().hex[:6].upper()}",
                "title": item.get("title", "Security Finding"),
                "severity": sev_str,
                "category": item.get("category", "Vulnerability"),
                "url": item.get("url") or item.get("target_url") or "https://target.corp",
                "endpoint": item.get("endpoint", "/"),
                "description": item.get("description", ""),
                "impact": item.get("impact", ""),
                "remediation": item.get("remediation", ""),
                "cve_id": item.get("cve_id") or item.get("cve") or "",
                "cwe_id": item.get("cwe_id", ""),
                "owasp_tag": item.get("owasp_tag", ""),
            }
        return {
            "id": f"FINDING-{uuid4().hex[:6].upper()}",
            "title": str(item),
            "severity": "MEDIUM",
            "category": "Vulnerability",
            "url": "https://target.corp",
            "endpoint": "/",
            "description": "",
            "impact": "",
            "remediation": "",
            "cve_id": "",
            "cwe_id": "",
            "owasp_tag": "",
        }

    @classmethod
    def format_ecs(cls, item: WebFinding | dict[str, Any]) -> dict[str, Any]:
        """Serialize finding to Elastic Common Schema (ECS v8.11) JSON."""
        f = cls._normalize_finding(item)
        sev_str = f["severity"]
        try:
            sev_enum = RiskSeverity(sev_str)
            num_sev = cls.SEVERITY_NUMERIC_MAP.get(sev_enum, 5)
        except Exception:
            num_sev = 5

        now_iso = datetime.now(UTC).isoformat()

        return {
            "@timestamp": now_iso,
            "ecs": {"version": "8.11.0"},
            "event": {
                "id": str(uuid4()),
                "dataset": "netspecter.security_audit",
                "category": ["intrusion_detection", "vulnerability"],
                "kind": "alert",
                "severity": num_sev,
                "action": "vulnerability_detected",
            },
            "vulnerability": {
                "id": f["cve_id"] or f["id"],
                "severity": sev_str,
                "description": f["description"],
                "category": f["category"],
                "reference": f["url"],
            },
            "threat": {
                "framework": "MITRE ATT&CK",
                "tactic": {"name": f["category"]},
                "technique": {"id": f["cwe_id"] or "T1190", "name": f["title"]},
            },
            "url": {"original": f["url"], "path": f["endpoint"]},
            "remediation": {"hint": f["remediation"]},
            "message": f"[{sev_str}] {f['title']} detected at {f['url']}",
        }

    @classmethod
    def format_splunk_hec(
        cls,
        item: WebFinding | dict[str, Any],
        index: str = "security_alerts",
        sourcetype: str = "netspecter:alert",
        host: str = "netspecter.corp",
    ) -> dict[str, Any]:
        """Serialize finding to Splunk HTTP Event Collector (HEC) JSON payload."""
        f = cls._normalize_finding(item)
        now_ts = datetime.now(UTC).timestamp()

        return {
            "time": now_ts,
            "host": host,
            "source": "netspecter-scanner",
            "sourcetype": sourcetype,
            "index": index,
            "event": {
                "event_id": f["id"],
                "title": f["title"],
                "severity": f["severity"],
                "category": f["category"],
                "url": f["url"],
                "endpoint": f["endpoint"],
                "cve": f["cve_id"],
                "cwe": f["cwe_id"],
                "owasp": f["owasp_tag"],
                "description": f["description"],
                "impact": f["impact"],
                "remediation": f["remediation"],
            },
        }

    @classmethod
    def format_sentinel_cef(cls, item: WebFinding | dict[str, Any]) -> str:
        """Serialize finding to ArcSight / Microsoft Sentinel Common Event Format (CEF)."""
        f = cls._normalize_finding(item)
        sev_str = f["severity"]
        try:
            sev_enum = RiskSeverity(sev_str)
            cef_sev = cls.CEF_SEVERITY_MAP.get(sev_enum, 5)
        except Exception:
            cef_sev = 5

        # Escape special characters per CEF standard
        def sanitize_cef(s: str) -> str:
            return s.replace("\\", "\\\\").replace("|", "\\|").replace("=", "\\=")

        title = sanitize_cef(f["title"][:80])
        fid = sanitize_cef(f["id"])
        url = sanitize_cef(f["url"])
        desc = sanitize_cef(f["description"][:120])
        rem = sanitize_cef(f["remediation"][:100])
        cve = sanitize_cef(f["cve_id"])

        return (
            f"CEF:0|NetSpecter|NetSpecter-SOAR|0.1.0|{fid}|{title}|{cef_sev}|"
            f"msg={desc} request={url} cs1Label=Remediation cs1={rem} cs2Label=CVE cs2={cve}"
        )

    @classmethod
    def format_syslog_rfc5424(
        cls,
        item: WebFinding | dict[str, Any],
        hostname: str = "netspecter.corp",
        app_name: str = "NetSpecter",
        proc_id: str = "soar",
    ) -> str:
        """Serialize finding to RFC 5424 standard Syslog message."""
        f = cls._normalize_finding(item)
        now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        # Facility: 1 (user-level), Severity: 3 (Error) or 4 (Warning)
        pri = 131 if f["severity"] in ("CRITICAL", "HIGH") else 134
        fid = f["id"].replace('"', "")
        sev = f["severity"]
        title = f["title"].replace('"', "")
        url = f["url"].replace('"', "")

        sd_element = f'[netspecter@4321 id="{fid}" severity="{sev}"]'
        msg = f"{title} - Target: {url}"

        return f"<{pri}>1 {now_iso} {hostname} {app_name} {proc_id} ID01 {sd_element} {msg}"

    @classmethod
    def format_webhook_generic(cls, item: WebFinding | dict[str, Any]) -> dict[str, Any]:
        """Serialize finding to standard JSON webhook payload for ChatOps & notification hubs."""
        f = cls._normalize_finding(item)
        return {
            "source": "NetSpecter Security Intelligence",
            "timestamp": datetime.now(UTC).isoformat(),
            "alert": {
                "id": f["id"],
                "title": f["title"],
                "severity": f["severity"],
                "url": f["url"],
                "cve": f["cve_id"],
                "summary": f["description"],
                "recommended_action": f["remediation"],
            },
        }

    @classmethod
    async def stream_event(
        cls,
        payload: dict[str, Any] | str,
        endpoint: str,
        format_type: SiemFormat = SiemFormat.ECS,
        auth_token: str | None = None,
        dry_run: bool = True,
        timeout: float = 10.0,
    ) -> SiemStreamLog:
        """Stream an individual event to remote SIEM or simulate in dry-run mode."""
        preview = json.dumps(payload)[:200] if isinstance(payload, dict) else str(payload)[:200]

        if dry_run or not endpoint or endpoint.startswith("mock://") or "example.corp" in endpoint:
            logger.info("Simulated SIEM stream (%s) to %s: %s", format_type, endpoint, preview)
            return SiemStreamLog(
                format=format_type,
                destination_endpoint=endpoint or "local://siem-collector",
                payload_preview=preview,
                status="SIMULATED",
            )

        headers: dict[str, str] = {}
        if format_type == SiemFormat.SPLUNK_HEC and auth_token:
            headers["Authorization"] = f"Splunk {auth_token}"
            headers["Content-Type"] = "application/json"
        elif auth_token:
            headers["Authorization"] = f"Bearer {auth_token}"

        if isinstance(payload, dict):
            headers.setdefault("Content-Type", "application/json")
        else:
            headers.setdefault("Content-Type", "text/plain")

        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                if isinstance(payload, dict):
                    res = await client.post(endpoint, json=payload, headers=headers)
                else:
                    res = await client.post(endpoint, content=payload, headers=headers)

                status_str = (
                    "STREAMED" if res.status_code in (200, 201, 202) else f"HTTP_{res.status_code}"
                )
                return SiemStreamLog(
                    format=format_type,
                    destination_endpoint=endpoint,
                    payload_preview=preview,
                    status=status_str,
                )
        except Exception as exc:
            logger.warning("SIEM streaming failed to %s: %s", endpoint, exc)
            return SiemStreamLog(
                format=format_type,
                destination_endpoint=endpoint,
                payload_preview=preview,
                status=f"FAILED: {exc}",
            )

    @classmethod
    async def batch_stream_findings(
        cls,
        findings: Sequence[WebFinding | dict[str, Any]],
        format_type: SiemFormat = SiemFormat.ECS,
        endpoint: str | None = None,
        auth_token: str | None = None,
        dry_run: bool = True,
    ) -> list[SiemStreamLog]:
        """Convert a list of findings to target SIEM format and stream/simulate each record."""
        target_endpoint = endpoint or "https://siem.corp/api/v1/events"
        logs: list[SiemStreamLog] = []

        for f in findings:
            payload: dict[str, Any] | str
            if format_type == SiemFormat.ECS:
                payload = cls.format_ecs(f)
            elif format_type == SiemFormat.SPLUNK_HEC:
                payload = cls.format_splunk_hec(f)
            elif format_type == SiemFormat.SENTINEL_CEF:
                payload = cls.format_sentinel_cef(f)
            elif format_type == SiemFormat.SYSLOG_RFC5424:
                payload = cls.format_syslog_rfc5424(f)
            else:
                payload = cls.format_webhook_generic(f)

            log = await cls.stream_event(
                payload=payload,
                endpoint=target_endpoint,
                format_type=format_type,
                auth_token=auth_token,
                dry_run=dry_run,
            )
            logs.append(log)

        return logs
