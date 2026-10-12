"""
NetSpecter Asynchronous Scan Orchestration & WebSocket Telemetry Manager.
Executes background security audits across Port Scanning, Nuclei CVE evaluation,
Web Crawling, and Secret Discovery, streaming real-time event packets to WebSockets.
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

from fastapi import WebSocket

from netspecter.core.models import (
    CrawlAuditReport,
    NetSpecterReport,
    RiskSeverity,
    WebFinding,
)
from netspecter.crawler.engine import AsyncCrawlerEngine
from netspecter.dashboard.models import (
    LogMessage,
    ScanProfile,
    ScanRequest,
    ScanStatus,
)
from netspecter.dashboard.storage import scan_storage
from netspecter.scanner.port_scanner import parse_port_range, scan_host_ports
from netspecter.secrets.engine import AsyncSecretScanner
from netspecter.templates.loader import TemplateLoader
from netspecter.templates.runner import TemplateEngine
from netspecter.web.ssl_audit import audit_tls_certificate

logger = logging.getLogger("netspecter.dashboard.manager")


class ScanManager:
    """Orchestrates concurrent background audit runs and streams real-time telemetry."""

    def __init__(self) -> None:
        self._active_tasks: dict[str, asyncio.Task[None]] = {}
        # scan_id -> list of active WebSockets
        self._listeners: dict[str, list[WebSocket]] = {}
        # Global dashboard listeners
        self._global_listeners: list[WebSocket] = []
        self._lock = asyncio.Lock()
        self.start_time = time.time()

    async def register_listener(self, websocket: WebSocket, scan_id: str | None = None) -> None:
        """Register a WebSocket client for real-time telemetry."""
        async with self._lock:
            if scan_id:
                self._listeners.setdefault(scan_id, []).append(websocket)
            else:
                self._global_listeners.append(websocket)

    async def unregister_listener(self, websocket: WebSocket, scan_id: str | None = None) -> None:
        """Remove a disconnected WebSocket client."""
        async with self._lock:
            if scan_id and scan_id in self._listeners:
                if websocket in self._listeners[scan_id]:
                    self._listeners[scan_id].remove(websocket)
            elif websocket in self._global_listeners:
                self._global_listeners.remove(websocket)

    async def broadcast_event(self, scan_id: str, event_type: str, data: dict[str, Any]) -> None:
        """Transmit a structured telemetry packet to all listening clients."""
        payload = {
            "scan_id": scan_id,
            "event": event_type,
            "data": data,
            "timestamp": datetime.now(UTC).isoformat(),
        }

        # Send to scan-specific listeners
        targets = list(self._listeners.get(scan_id, []))
        for ws in targets:
            try:
                await ws.send_json(payload)
            except Exception:
                await self.unregister_listener(ws, scan_id)

        # Broadcast progress and completions to global listeners
        if event_type in ("progress", "completed", "failed", "finding"):
            global_targets = list(self._global_listeners)
            for ws in global_targets:
                try:
                    await ws.send_json(payload)
                except Exception:
                    await self.unregister_listener(ws)

    async def emit_log(self, scan_id: str, message: str, level: str = "INFO", phase: str = "general") -> None:
        """Emit and store an execution log message."""
        log = LogMessage(level=level, message=message, phase=phase)
        await scan_storage.append_log(scan_id, log)
        await self.broadcast_event(scan_id, "log", log.model_dump(mode="json"))

    async def emit_progress(self, scan_id: str, progress: int, phase: str) -> None:
        """Update and broadcast task progression."""
        await scan_storage.update_progress(scan_id, progress, phase, ScanStatus.RUNNING)
        await self.broadcast_event(
            scan_id,
            "progress",
            {"progress_percent": progress, "phase": phase},
        )

    async def emit_finding(self, scan_id: str, finding: WebFinding) -> None:
        """Emit and broadcast a discovered vulnerability finding."""
        await self.broadcast_event(scan_id, "finding", finding.model_dump(mode="json"))

    async def start_scan(self, request: ScanRequest) -> str:
        """Initiate background audit task and return unique scan identifier."""
        scan_id = str(uuid4())[:8]
        await scan_storage.create_scan(scan_id, request)

        task = asyncio.create_task(self._run_scan_job(scan_id, request))
        self._active_tasks[scan_id] = task

        logger.info(f"Launched background scan task [{scan_id}] for {request.target}")
        return scan_id

    async def cancel_scan(self, scan_id: str) -> bool:
        """Cancel an in-progress scan task."""
        task = self._active_tasks.get(scan_id)
        if task and not task.done():
            task.cancel()
        scan = await scan_storage.get_scan(scan_id)
        if scan and scan.summary.status != ScanStatus.CANCELLED:
            await scan_storage.update_progress(scan_id, 100, "Cancelled", ScanStatus.CANCELLED)
            await self.emit_log(scan_id, "Scan cancelled by user request.", level="WARNING")
            await self.broadcast_event(scan_id, "cancelled", {})
            return True
        return False

    async def _run_scan_job(self, scan_id: str, request: ScanRequest) -> None:
        """Background execution worker for orchestrated security audits."""
        start_time = time.perf_counter()
        target = request.target.strip()
        parsed = urlparse(target if "://" in target else f"http://{target}")
        host = parsed.hostname or target
        base_url = f"{parsed.scheme or 'http'}://{host}"
        if parsed.port and parsed.port not in (80, 443):
            base_url = f"{base_url}:{parsed.port}"

        report = NetSpecterReport(target=target)

        try:
            await self.emit_progress(scan_id, 5, "Resolving Target")
            await self.emit_log(scan_id, f"Beginning NetSpecter audit on {target} ({host})", "INFO", "Init")

            # -------------------------------------------------------------
            # Phase 1: Port and Service Discovery
            # -------------------------------------------------------------
            if request.profile in (ScanProfile.FULL, ScanProfile.QUICK, ScanProfile.PORT_ONLY):
                await self.emit_progress(scan_id, 15, "Port & Service Discovery")
                port_spec = "top20" if request.profile == ScanProfile.QUICK else (request.ports or "top20")
                ports = parse_port_range(port_spec)
                await self.emit_log(scan_id, f"Probing {len(ports)} TCP ports on {host}...", "INFO", "Network")

                try:
                    host_finding = await scan_host_ports(
                        host,
                        ports=ports,
                        concurrency=request.concurrency,
                        grab_banner=True,
                    )
                    report.hosts = [host_finding]
                    open_count = len(host_finding.open_ports)
                    await self.emit_log(
                        scan_id,
                        f"Port scan completed. Discovered {open_count} open service ports.",
                        "SUCCESS",
                        "Network",
                    )
                except Exception as exc:
                    await self.emit_log(scan_id, f"Port scan failed: {exc}", "WARNING", "Network")

            # -------------------------------------------------------------
            # Phase 2: SSL/TLS Cryptographic Audit
            # -------------------------------------------------------------
            if request.profile in (ScanProfile.FULL, ScanProfile.QUICK):
                await self.emit_progress(scan_id, 35, "Cryptographic Audit")
                await self.emit_log(scan_id, f"Auditing TLS/SSL certificate chains on {host}:443...", "INFO", "Crypto")
                try:
                    tls_cert, ssl_findings = await audit_tls_certificate(base_url)
                    if tls_cert:
                        report.tls_audit = tls_cert
                        grade = tls_cert.grade or "A"
                        await self.emit_log(
                            scan_id,
                            f"SSL Audit Grade: [{grade}]. Expired: {tls_cert.is_expired}, Days Left: {tls_cert.days_left}",
                            "SUCCESS" if not tls_cert.is_expired else "WARNING",
                            "Crypto",
                        )
                    for sf in ssl_findings:
                        report.all_findings.append(sf)
                        await self.emit_finding(scan_id, sf)
                except Exception as exc:
                    await self.emit_log(scan_id, f"SSL audit skipped/failed: {exc}", "INFO", "Crypto")

            # -------------------------------------------------------------
            # Phase 3: Web Crawler & Application Discovery
            # -------------------------------------------------------------
            crawl_report: CrawlAuditReport | None = None
            if request.profile in (ScanProfile.FULL, ScanProfile.SECRETS_ONLY):
                await self.emit_progress(scan_id, 50, "Web Surface Crawling")
                await self.emit_log(scan_id, f"Crawling web endpoints on {base_url}...", "INFO", "Web")
                try:
                    crawler = AsyncCrawlerEngine(
                        target_url=base_url,
                        max_urls=15,
                        concurrency=5,
                        timeout=5.0,
                    )
                    crawl_report = await crawler.crawl()
                    report.crawl_audit = crawl_report
                    await self.emit_log(
                        scan_id,
                        f"Crawled {len(crawl_report.endpoints)} endpoints, identified {len(crawl_report.api_surfaces)} API routes.",
                        "SUCCESS",
                        "Web",
                    )
                except Exception as exc:
                    await self.emit_log(scan_id, f"Crawler encountered notice: {exc}", "INFO", "Web")

            # -------------------------------------------------------------
            # Phase 4: Nuclei YAML Security Templates & CVE Audit
            # -------------------------------------------------------------
            if request.profile in (ScanProfile.FULL, ScanProfile.TEMPLATES_CVE):
                await self.emit_progress(scan_id, 70, "Nuclei CVE Vulnerability Audit")
                await self.emit_log(scan_id, "Loading community YAML vulnerability templates...", "INFO", "Templates")

                all_tmpls = TemplateLoader.load_builtin_templates()
                if request.template_tags:
                    all_tmpls = TemplateLoader.filter_templates(all_tmpls, tags=request.template_tags)
                if request.template_ids:
                    all_tmpls = TemplateLoader.filter_templates(all_tmpls, ids=request.template_ids)

                await self.emit_log(scan_id, f"Evaluating {len(all_tmpls)} declarative CVE templates against {base_url}...", "INFO", "Templates")

                try:
                    tmpl_engine = TemplateEngine(
                        base_url=base_url,
                        templates=all_tmpls,
                        concurrency=request.concurrency,
                        timeout=6.0,
                    )
                    tmpl_report = await tmpl_engine.run()
                    report.template_audit = tmpl_report

                    for match in tmpl_report.matches:
                        await self.emit_log(
                            scan_id,
                            f"🚨 VULNERABILITY CONFIRMED: [{match.template_id}] Severity: {match.severity.value}",
                            "ERROR" if match.severity in (RiskSeverity.CRITICAL, RiskSeverity.HIGH) else "WARNING",
                            "Templates",
                        )
                        await self.broadcast_event(
                            scan_id,
                            "finding",
                            {"id": match.template_id, "title": match.template_name, "severity": match.severity.value},
                        )

                    await self.emit_log(
                        scan_id,
                        f"Template evaluation complete. Found {len(tmpl_report.matches)} indicator matches.",
                        "SUCCESS",
                        "Templates",
                    )
                except Exception as exc:
                    await self.emit_log(scan_id, f"Template execution issue: {exc}", "WARNING", "Templates")

            # -------------------------------------------------------------
            # Phase 5: Secrets & Leaked Credentials Scanner
            # -------------------------------------------------------------
            if request.include_secrets and request.profile in (ScanProfile.FULL, ScanProfile.SECRETS_ONLY):
                await self.emit_progress(scan_id, 85, "Secrets & Token Discovery")
                await self.emit_log(scan_id, "Auditing client endpoints for leaked tokens and private keys...", "INFO", "Secrets")

                try:
                    secret_scanner = AsyncSecretScanner(
                        target=base_url,
                        crawl_report=crawl_report,
                        concurrency=request.concurrency,
                        verify=True,
                    )
                    secret_report = await secret_scanner.scan()
                    report.secret_audit = secret_report

                    for sec in secret_report.findings:
                        web_f = sec.to_web_finding()
                        report.all_findings.append(web_f)

                        log_msg = f"⚠️ LEAKED CREDENTIAL: {sec.rule_name} ({sec.category.value})"
                        if sec.is_live_valid and sec.verification_details:
                            log_msg = f"🚨 [LIVE VERIFIED] {sec.rule_name}: {sec.verification_details.summary_line()}"

                        await self.emit_log(
                            scan_id,
                            log_msg,
                            "ERROR" if sec.severity in (RiskSeverity.CRITICAL, RiskSeverity.HIGH) else "WARNING",
                            "Secrets",
                        )
                        await self.broadcast_event(
                            scan_id,
                            "finding",
                            {"id": sec.id, "title": web_f.title, "severity": sec.severity.value},
                        )

                    await self.emit_log(
                        scan_id,
                        f"Secret audit finished. Discovered {len(secret_report.findings)} credential leaks.",
                        "SUCCESS",
                        "Secrets",
                    )
                except Exception as exc:
                    await self.emit_log(scan_id, f"Secret scanning notice: {exc}", "INFO", "Secrets")

            # -------------------------------------------------------------
            # Phase 6: Finalization & Summary Metrics
            # -------------------------------------------------------------
            await self.emit_progress(scan_id, 95, "Synthesizing Risk Graph")
            report.calculate_summary()

            duration = time.perf_counter() - start_time
            await scan_storage.complete_scan(scan_id, report, duration)

            await self.emit_progress(scan_id, 100, "Completed")
            await self.emit_log(
                scan_id,
                f"✅ Scan completed in {duration:.2f}s! Total Findings: {len(report.all_findings)}",
                "SUCCESS",
                "Complete",
            )
            await self.broadcast_event(scan_id, "completed", {"duration_seconds": round(duration, 2)})

        except asyncio.CancelledError:
            logger.info(f"Scan [{scan_id}] task was cancelled.")
        except Exception as exc:
            logger.error(f"Scan [{scan_id}] execution failed: {exc}", exc_info=True)
            await scan_storage.fail_scan(scan_id, str(exc))
            await self.emit_log(scan_id, f"Audit failed: {exc}", "ERROR", "Failure")
            await self.broadcast_event(scan_id, "failed", {"error": str(exc)})
        finally:
            self._active_tasks.pop(scan_id, None)


# Global singleton manager instance
scan_manager = ScanManager()
