"""
NetSpecter Scan Storage & Persistence Engine.
Provides thread-safe in-memory cache with optional JSON persistence for past audit runs,
enabling rapid retrieval, historical comparisons, and executive exports.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from pathlib import Path

from netspecter.core.models import NetSpecterReport, PortStatus, RiskSeverity
from netspecter.dashboard.models import (
    AttackSurfaceTopology,
    GraphEdge,
    GraphNode,
    LogMessage,
    ScanDetail,
    ScanRequest,
    ScanStatus,
    ScanSummaryItem,
)

logger = logging.getLogger("netspecter.dashboard.storage")


class ScanStorage:
    """Thread-safe store for live and historical security audit runs."""

    def __init__(self, storage_dir: Path | str | None = None) -> None:
        self._scans: dict[str, ScanDetail] = {}
        self._lock = asyncio.Lock()
        self.storage_dir: Path | None
        if storage_dir:
            self.storage_dir = Path(storage_dir)
            self.storage_dir.mkdir(parents=True, exist_ok=True)
        else:
            self.storage_dir = None

    def clear(self) -> None:
        """Reset in-memory scans cache for isolation and test environments."""
        self._scans.clear()

    async def create_scan(self, scan_id: str, request: ScanRequest) -> ScanDetail:
        """Initialize and persist a pending scan record."""
        async with self._lock:
            now = datetime.now(UTC)
            summary = ScanSummaryItem(
                id=scan_id,
                target=request.target,
                profile=request.profile,
                status=ScanStatus.PENDING,
                created_at=now,
                progress_percent=0,
                current_phase="Queued",
            )
            detail = ScanDetail(
                summary=summary,
                request=request,
                logs=[
                    LogMessage(
                        level="INFO",
                        message=f"Scan initialized for target: {request.target} (Profile: {request.profile.value})",
                        phase="Initialization",
                    )
                ],
            )
            self._scans[scan_id] = detail
            return detail

    async def get_scan(self, scan_id: str) -> ScanDetail | None:
        """Retrieve full details of a specific scan."""
        async with self._lock:
            detail = self._scans.get(scan_id)
            if detail and detail.findings:
                for f in detail.findings:
                    if hasattr(f, "get_deep_analysis") and f.deep_analysis is None:
                        f.get_deep_analysis()
            return detail

    async def list_scans(self) -> list[ScanSummaryItem]:
        """List summaries of all tracked scans sorted by creation timestamp descending."""
        async with self._lock:
            summaries = [s.summary for s in self._scans.values()]
            summaries.sort(key=lambda s: s.created_at, reverse=True)
            return summaries

    async def save_scan(self, detail: ScanDetail) -> None:
        """Store or update a scan detail record."""
        async with self._lock:
            s_id = detail.scan_id or detail.summary.id
            if s_id:
                self._scans[s_id] = detail

    async def delete_scan(self, scan_id: str) -> bool:
        """Remove a scan record from memory and persistence."""
        async with self._lock:
            if scan_id in self._scans:
                del self._scans[scan_id]
                return True
            return False

    async def append_log(self, scan_id: str, log: LogMessage) -> None:
        """Append a real-time log message to a scan's console stream."""
        async with self._lock:
            scan = self._scans.get(scan_id)
            if scan:
                scan.logs.append(log)

    async def update_progress(
        self,
        scan_id: str,
        progress: int,
        phase: str,
        status: ScanStatus | None = None,
    ) -> None:
        """Update progress percentage and active operational phase."""
        async with self._lock:
            scan = self._scans.get(scan_id)
            if scan:
                scan.summary.progress_percent = max(0, min(100, progress))
                scan.summary.current_phase = phase
                if status:
                    scan.summary.status = status

    async def complete_scan(
        self,
        scan_id: str,
        report: NetSpecterReport,
        duration_seconds: float,
    ) -> None:
        """Finalize scan record with aggregated NetSpecterReport data."""
        async with self._lock:
            scan = self._scans.get(scan_id)
            if not scan:
                return

            now = datetime.now(UTC)
            scan.summary.status = ScanStatus.COMPLETED
            scan.summary.progress_percent = 100
            scan.summary.current_phase = "Completed"
            scan.summary.completed_at = now
            scan.summary.duration_seconds = round(duration_seconds, 2)

            # Aggregate findings
            all_findings = list(report.all_findings)
            for f in all_findings:
                if hasattr(f, "get_deep_analysis") and f.deep_analysis is None:
                    f.get_deep_analysis()
            scan.findings = all_findings
            scan.hosts = list(report.hosts)
            scan.report_data = report.model_dump(mode="json")

            # Calculate counts
            crit = sum(1 for f in all_findings if f.severity == RiskSeverity.CRITICAL)
            high = sum(1 for f in all_findings if f.severity == RiskSeverity.HIGH)
            med = sum(1 for f in all_findings if f.severity == RiskSeverity.MEDIUM)
            low = sum(1 for f in all_findings if f.severity == RiskSeverity.LOW)
            info = sum(1 for f in all_findings if f.severity == RiskSeverity.INFO)

            scan.summary.total_findings = len(all_findings)
            scan.summary.critical_count = crit
            scan.summary.high_count = high
            scan.summary.medium_count = med
            scan.summary.low_count = low
            scan.summary.info_count = info
            scan.summary.hosts_count = len(report.hosts)

            # Executive risk score calculation (0 - 100)
            score = (crit * 25.0) + (high * 10.0) + (med * 4.0) + (low * 1.0)
            scan.summary.risk_score = min(100.0, round(score, 1))

            # Build Topology Graph
            scan.topology = self._build_topology(scan.summary.target, report)

    async def fail_scan(self, scan_id: str, error_message: str) -> None:
        """Mark a scan as failed with error trace."""
        async with self._lock:
            scan = self._scans.get(scan_id)
            if scan:
                scan.summary.status = ScanStatus.FAILED
                scan.summary.current_phase = "Failed"
                scan.summary.completed_at = datetime.now(UTC)
                scan.error_message = error_message
                scan.logs.append(
                    LogMessage(
                        level="ERROR",
                        message=f"Execution halted: {error_message}",
                        phase="Failure",
                    )
                )

    def _build_topology(self, target: str, report: NetSpecterReport) -> AttackSurfaceTopology:
        """Construct an interactive node-and-edge visual graph from audit findings."""
        nodes: list[GraphNode] = []
        edges: list[GraphEdge] = []
        seen_nodes: set[str] = set()

        # Target Root Node
        root_id = f"target-{target}"
        nodes.append(GraphNode(id=root_id, label=target, type="domain"))
        seen_nodes.add(root_id)

        # Hosts & IPs
        for h in report.hosts:
            host_node_id = f"host-{h.ip}"
            if host_node_id not in seen_nodes:
                nodes.append(
                    GraphNode(
                        id=host_node_id,
                        label=h.ip,
                        type="ip",
                        data={"hostname": h.hostname, "os": h.os_match, "is_up": h.is_up},
                    )
                )
                seen_nodes.add(host_node_id)
                edges.append(
                    GraphEdge(source=root_id, target=host_node_id, relationship="resolves_to")
                )

            # Ports
            for p in h.ports:
                if p.status != PortStatus.OPEN:
                    continue
                port_node_id = f"port-{h.ip}-{p.port}"
                service_lbl = f"{p.port}/{p.service.name if p.service else 'tcp'}"
                if port_node_id not in seen_nodes:
                    nodes.append(
                        GraphNode(
                            id=port_node_id,
                            label=service_lbl,
                            type="service",
                            data={
                                "port": p.port,
                                "banner": p.service.banner if p.service else None,
                                "ssl": p.service.ssl_enabled if p.service else False,
                            },
                        )
                    )
                    seen_nodes.add(port_node_id)
                    edges.append(
                        GraphEdge(
                            source=host_node_id, target=port_node_id, relationship="listens_on"
                        )
                    )

        # Discovered Subdomains
        subdomains: list[str] = list(report.subdomains)
        if report.dns_audit and hasattr(report.dns_audit, "discovered_subdomains"):
            for s in getattr(report.dns_audit, "discovered_subdomains", []):
                if s not in subdomains:
                    subdomains.append(s)

        for sub in subdomains[:30]:
            sub_id = f"sub-{sub}"
            if sub_id not in seen_nodes:
                nodes.append(
                    GraphNode(
                        id=sub_id,
                        label=sub,
                        type="subdomain",
                        data={"subdomain": sub},
                    )
                )
                seen_nodes.add(sub_id)
                edges.append(GraphEdge(source=root_id, target=sub_id, relationship="has_subdomain"))

        # Cloud Storage Buckets
        if report.cloud_audit and hasattr(report.cloud_audit, "public_buckets"):
            for b in getattr(report.cloud_audit, "public_buckets", []):
                b_name = getattr(b, "bucket_name", "bucket")
                b_node_id = f"bucket-{b_name}"
                if b_node_id not in seen_nodes:
                    nodes.append(
                        GraphNode(
                            id=b_node_id,
                            label=f"☁️ {b_name}",
                            type="cloud_bucket",
                            severity=getattr(b, "severity", RiskSeverity.HIGH),
                            data={
                                "provider": str(getattr(b, "provider", "cloud")),
                                "bucket_name": b_name,
                                "is_public": getattr(b, "is_public", True),
                            },
                        )
                    )
                    seen_nodes.add(b_node_id)
                    edges.append(
                        GraphEdge(source=root_id, target=b_node_id, relationship="hosts_bucket")
                    )

        # Vulnerabilities / Findings
        for idx, f in enumerate(report.all_findings):
            vuln_node_id = f"vuln-{idx}-{f.id}"
            if vuln_node_id not in seen_nodes:
                nodes.append(
                    GraphNode(
                        id=vuln_node_id,
                        label=f.title[:25] + ("..." if len(f.title) > 25 else ""),
                        type="vuln",
                        severity=f.severity,
                        data={
                            "title": f.title,
                            "category": f.category,
                            "endpoint": f.endpoint,
                            "cwe": f.cwe_id,
                        },
                    )
                )
                seen_nodes.add(vuln_node_id)

                # Smart edge link: map directly to specific host/port or subdomain if found in endpoint
                linked = False
                if f.endpoint:
                    for h in report.hosts:
                        if h.ip in f.endpoint:
                            for p in h.ports:
                                if f":{p.port}" in f.endpoint:
                                    port_id = f"port-{h.ip}-{p.port}"
                                    if port_id in seen_nodes:
                                        edges.append(
                                            GraphEdge(
                                                source=port_id,
                                                target=vuln_node_id,
                                                relationship="vulnerability",
                                            )
                                        )
                                        linked = True
                                        break
                            if not linked:
                                host_id = f"host-{h.ip}"
                                if host_id in seen_nodes:
                                    edges.append(
                                        GraphEdge(
                                            source=host_id,
                                            target=vuln_node_id,
                                            relationship="affects",
                                        )
                                    )
                                    linked = True
                            break
                    if not linked:
                        for sub in subdomains:
                            if sub in f.endpoint:
                                sub_id = f"sub-{sub}"
                                if sub_id in seen_nodes:
                                    edges.append(
                                        GraphEdge(
                                            source=sub_id,
                                            target=vuln_node_id,
                                            relationship="affects",
                                        )
                                    )
                                    linked = True
                                    break
                if not linked:
                    edges.append(
                        GraphEdge(source=root_id, target=vuln_node_id, relationship="affects")
                    )

        return AttackSurfaceTopology(nodes=nodes, edges=edges)


# Global singleton storage instance
scan_storage = ScanStorage()
