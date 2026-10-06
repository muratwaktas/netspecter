"""
NetSpecter Distributed Master / Coordinator.
Manages multi-target campaigns, task dispatching, worker node health sweeps,
fault-tolerant retry reconciliation, and unified multi-agent report aggregation.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from datetime import UTC, datetime

from netspecter.cloud.models import CloudAuditReport
from netspecter.core.models import (
    CrawlAuditReport,
    DnsAuditReport,
    HostFinding,
    NetSpecterReport,
    RiskSeverity,
    WafAuditReport,
    WebAuditReport,
    WebFinding,
)
from netspecter.crypto.models import TlsAuditReport
from netspecter.distributed.broker import BaseTaskBroker
from netspecter.distributed.models import (
    DistributedJobConfig,
    DistributedJobReport,
    ScanTask,
    TaskStatus,
    WorkerNode,
)
from netspecter.distributed.sharding import TargetPartitioner
from netspecter.secrets.models import SecretScanReport

logger = logging.getLogger("netspecter.distributed.coordinator")


class DistributedCoordinator:
    """
    Central orchestrator of a distributed security assessment campaign.
    Distributes tasks, enforces dead-worker recovery, and stitches together
    partial results into an authoritative NetSpecterReport.
    """

    def __init__(self, config: DistributedJobConfig, broker: BaseTaskBroker) -> None:
        self.config = config
        self.broker = broker
        self.partitioner = TargetPartitioner(config)

    async def initialize_job(self) -> list[ScanTask]:
        """Generate and enqueue all work items for the configured job."""
        tasks = self.partitioner.generate_tasks()
        await self.broker.submit_tasks(tasks)
        logger.info(
            f"Job [{self.config.job_id}] initialized with {len(tasks)} tasks across targets: {self.config.targets}"
        )
        return tasks

    async def wait_for_completion(
        self,
        progress_callback: Callable[[int, int, list[WorkerNode]], None] | None = None,
        poll_interval: float = 0.5,
    ) -> DistributedJobReport:
        """
        Poll broker until all job tasks reach terminal state or timeout expires.
        Monitors worker health and triggers recovery for abandoned tasks.
        """
        start_time = time.perf_counter()
        deadline = start_time + self.config.task_timeout_seconds

        while time.perf_counter() < deadline:
            # Reclaim tasks from timed-out workers
            recovered = await self.broker.sweep_dead_workers(
                timeout_seconds=self.config.heartbeat_timeout_seconds
            )
            if recovered:
                logger.warning(
                    f"Coordinator recovered {len(recovered)} tasks from dead workers: {recovered}"
                )

            # Query current task and worker states
            tasks = await self.broker.list_tasks(job_id=self.config.job_id)
            active_workers = await self.broker.get_active_workers(
                heartbeat_timeout=self.config.heartbeat_timeout_seconds
            )

            terminal_count = sum(1 for t in tasks if t.is_terminal)

            if progress_callback:
                progress_callback(terminal_count, len(tasks), active_workers)

            if tasks and terminal_count == len(tasks):
                # All tasks finalized
                break

            await asyncio.sleep(poll_interval)

        duration = time.perf_counter() - start_time
        final_tasks = await self.broker.list_tasks(job_id=self.config.job_id)
        for t in final_tasks:
            if not t.is_terminal:
                t.status = TaskStatus.TIMEOUT
                t.error_message = f"Task timed out after {self.config.task_timeout_seconds}s"
                t.completed_at = datetime.now(UTC)

        active_workers = await self.broker.get_active_workers(
            heartbeat_timeout=self.config.heartbeat_timeout_seconds
        )

        return self._aggregate_report(
            tasks=final_tasks,
            workers=active_workers,
            duration=duration,
        )

    def _aggregate_report(
        self,
        tasks: list[ScanTask],
        workers: list[WorkerNode],
        duration: float,
    ) -> DistributedJobReport:
        """
        Consolidate diverse task results into unified NetSpecterReport and DistributedJobReport.
        """
        targets_str = (
            ", ".join(self.config.targets)
            if len(self.config.targets) <= 3
            else f"{len(self.config.targets)} targets"
        )
        net_report = NetSpecterReport(
            title=f"NetSpecter Distributed Assessment - {self.config.title}",
            target=targets_str,
            scan_type="distributed_cluster",
            duration_seconds=round(duration, 2),
        )

        aggregated_findings: list[WebFinding] = []

        # Process each task result
        for task in tasks:
            if task.status != TaskStatus.COMPLETED or not task.result:
                continue

            res = task.result

            # 1. Host finding & ports
            if "host_finding" in res:
                try:
                    host = HostFinding.model_validate(res["host_finding"])
                    # Check if host IP already exists to merge ports
                    existing = next((h for h in net_report.hosts if h.ip == host.ip), None)
                    if existing:
                        for p in host.ports:
                            if p.port not in [ep.port for ep in existing.ports]:
                                existing.ports.append(p)
                    else:
                        net_report.hosts.append(host)
                except Exception as e:
                    logger.debug(f"Failed parsing host_finding from task {task.task_id}: {e}")

            # 2. Web Audit
            if "web_audit" in res:
                try:
                    web_audit = WebAuditReport.model_validate(res["web_audit"])
                    net_report.web_audits.append(web_audit)
                    for f in web_audit.findings:
                        aggregated_findings.append(f)
                except Exception as e:
                    logger.debug(f"Failed parsing web_audit from task {task.task_id}: {e}")

            # 3. DNS Audit
            if "dns_audit" in res and net_report.dns_audit is None:
                try:
                    net_report.dns_audit = DnsAuditReport.model_validate(res["dns_audit"])
                except Exception as e:
                    logger.debug(f"Failed parsing dns_audit from task {task.task_id}: {e}")
            if "dns_findings" in res:
                for df in res["dns_findings"]:
                    try:
                        aggregated_findings.append(WebFinding.model_validate(df))
                    except Exception:
                        pass

            # 4. WAF Audit
            if "waf_audit" in res and net_report.waf_audit is None:
                try:
                    net_report.waf_audit = WafAuditReport.model_validate(res["waf_audit"])
                except Exception as e:
                    logger.debug(f"Failed parsing waf_audit from task {task.task_id}: {e}")
            if "waf_findings" in res:
                for wf in res["waf_findings"]:
                    try:
                        aggregated_findings.append(WebFinding.model_validate(wf))
                    except Exception:
                        pass

            # 5. Crawl Audit
            if "crawl_audit" in res:
                try:
                    crawl_rep = CrawlAuditReport.model_validate(res["crawl_audit"])
                    if net_report.crawl_audit is None:
                        net_report.crawl_audit = crawl_rep
                    else:
                        net_report.crawl_audit.endpoints.extend(crawl_rep.endpoints)
                        net_report.crawl_audit.forms.extend(crawl_rep.forms)
                        net_report.crawl_audit.api_surfaces.extend(crawl_rep.api_surfaces)
                        net_report.crawl_audit.total_crawled += crawl_rep.total_crawled
                    for f in crawl_rep.findings:
                        aggregated_findings.append(f)
                except Exception as e:
                    logger.debug(f"Failed parsing crawl_audit from task {task.task_id}: {e}")

            # 6. TLS Crypto Audit
            if "tls_audit" in res:
                try:
                    tls_rep = TlsAuditReport.model_validate(res["tls_audit"])
                    for tf in tls_rep.findings:
                        aggregated_findings.append(tf.to_web_finding())
                except Exception as e:
                    logger.debug(f"Failed parsing tls_audit from task {task.task_id}: {e}")

            # 7. Cloud Audit
            if "cloud_audit" in res:
                try:
                    cloud_rep = CloudAuditReport.model_validate(res["cloud_audit"])
                    for cf in cloud_rep.all_findings:
                        aggregated_findings.append(cf.to_web_finding())
                except Exception as e:
                    logger.debug(f"Failed parsing cloud_audit from task {task.task_id}: {e}")

            # 8. Secret Scan
            if "secret_scan" in res:
                try:
                    secret_rep = SecretScanReport.model_validate(res["secret_scan"])
                    for sf in secret_rep.findings:
                        aggregated_findings.append(sf.to_web_finding())
                except Exception as e:
                    logger.debug(f"Failed parsing secret_scan from task {task.task_id}: {e}")

            # 9. Fuzz Findings
            if "fuzz_findings" in res:
                try:
                    for ff in res["fuzz_findings"]:
                        wf = WebFinding.model_validate(ff)
                        aggregated_findings.append(wf)
                except Exception as e:
                    logger.debug(f"Failed parsing fuzz_findings from task {task.task_id}: {e}")

            # 10. Template Findings
            if "template_findings" in res:
                try:
                    for tf in res["template_findings"]:
                        wf = WebFinding.model_validate(tf)
                        aggregated_findings.append(wf)
                except Exception as e:
                    logger.debug(f"Failed parsing template_findings from task {task.task_id}: {e}")

        # Deduplicate findings by (title, endpoint, severity)
        deduped_findings: list[WebFinding] = []
        seen_keys: set[tuple[str, str, RiskSeverity]] = set()
        for f in aggregated_findings:
            key = (f.title, f.endpoint, f.severity)
            if key not in seen_keys:
                seen_keys.add(key)
                deduped_findings.append(f)

        net_report.all_findings = deduped_findings
        net_report.calculate_summary()
        net_report.completed_at = datetime.now(UTC)

        completed_tasks = sum(1 for t in tasks if t.status == TaskStatus.COMPLETED)
        failed_tasks = sum(1 for t in tasks if t.status in (TaskStatus.FAILED, TaskStatus.TIMEOUT))
        cancelled_tasks = sum(1 for t in tasks if t.status == TaskStatus.CANCELLED)

        broker_name = type(self.broker).__name__

        return DistributedJobReport(
            job_id=self.config.job_id,
            title=self.config.title,
            completed_at=datetime.now(UTC),
            duration_seconds=round(duration, 2),
            broker_type=broker_name,
            total_tasks=len(tasks),
            completed_tasks=completed_tasks,
            failed_tasks=failed_tasks,
            cancelled_tasks=cancelled_tasks,
            active_workers_count=len(workers),
            participating_workers=workers,
            aggregated_report=net_report,
            all_findings=deduped_findings,
            tasks=tasks,
        )
