"""
NetSpecter Distributed Worker Node.
Handles worker node lifecycle, heartbeat propagation, task polling,
isolated engine execution, and fault-tolerant result delivery.
"""

from __future__ import annotations

import asyncio
import logging
import os
import socket
import time
from typing import Any
from uuid import uuid4

from netspecter.cloud.engine import AsyncCloudAuditor
from netspecter.crawler.engine import AsyncCrawlerEngine
from netspecter.crypto.engine import AsyncTlsAuditor
from netspecter.distributed.broker import BaseTaskBroker
from netspecter.distributed.models import (
    ScanTask,
    TaskType,
    WorkerNode,
    WorkerState,
)
from netspecter.distributed.sharding import extract_base_target
from netspecter.dns.engine import audit_dns_target
from netspecter.fuzzer.engine import AsyncFuzzEngine
from netspecter.scanner.port_scanner import parse_port_range, scan_host_ports
from netspecter.secrets.engine import AsyncSecretScanner
from netspecter.waf.engine import audit_waf_target
from netspecter.web.engine import audit_web_target

logger = logging.getLogger("netspecter.distributed.worker")


class DistributedWorker:
    """
    Autonomous worker node that polls tasks from a broker,
    executes them asynchronously via NetSpecter security engines,
    and returns verified findings to the coordinator.
    """

    def __init__(
        self,
        broker: BaseTaskBroker,
        worker_id: str | None = None,
        capabilities: list[TaskType] | None = None,
        concurrency: int = 1,
        heartbeat_interval: float = 3.0,
    ) -> None:
        self.broker = broker
        hostname = socket.gethostname()
        self.node = WorkerNode(
            worker_id=worker_id or f"worker-{hostname}-{uuid4().hex[:6]}",
            hostname=hostname,
            pid=os.getpid(),
            state=WorkerState.IDLE,
            capabilities=capabilities or list(TaskType),
            concurrency_limit=concurrency,
        )
        self.heartbeat_interval = heartbeat_interval
        self._is_running: bool = False
        self._heartbeat_task: asyncio.Task[None] | None = None
        self._worker_tasks: list[asyncio.Task[None]] = []

    @property
    def worker_id(self) -> str:
        return self.node.worker_id

    async def start(self) -> None:
        """Initialize worker, register with broker, and launch execution loops."""
        self._is_running = True
        self.node.state = WorkerState.IDLE
        self.node.update_heartbeat()
        await self.broker.register_heartbeat(self.node)

        # Launch background heartbeat
        self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())

        # Launch consumer loops
        for i in range(self.node.concurrency_limit):
            t = asyncio.create_task(self._worker_loop(worker_slot=i))
            self._worker_tasks.append(t)

        logger.info(
            f"Worker [{self.worker_id}] started with {self.node.concurrency_limit} concurrent slots."
        )

    async def stop(self) -> None:
        """Gracefully terminate worker loops and notify broker."""
        self._is_running = False
        if self._heartbeat_task:
            self._heartbeat_task.cancel()
            try:
                await self._heartbeat_task
            except asyncio.CancelledError:
                pass

        for t in self._worker_tasks:
            t.cancel()
        if self._worker_tasks:
            await asyncio.gather(*self._worker_tasks, return_exceptions=True)
            self._worker_tasks.clear()

        self.node.state = WorkerState.OFFLINE
        try:
            await self.broker.register_heartbeat(self.node)
        except Exception:
            pass
        logger.info(f"Worker [{self.worker_id}] stopped.")

    async def _heartbeat_loop(self) -> None:
        """Periodically broadcast node health to broker."""
        while self._is_running:
            try:
                self.node.update_heartbeat()
                await self.broker.register_heartbeat(self.node)
            except Exception as e:
                logger.debug(f"Worker [{self.worker_id}] heartbeat failed: {e}")
            await asyncio.sleep(self.heartbeat_interval)

    async def _worker_loop(self, worker_slot: int) -> None:
        """Poll and execute tasks from the broker."""
        while self._is_running:
            try:
                task = await self.broker.claim_task(
                    worker_id=self.worker_id,
                    capabilities=self.node.capabilities,
                    timeout=1.0,
                )
                if task is None:
                    await asyncio.sleep(0.05)
                    continue

                await self.broker.start_task(task.task_id, self.worker_id)
                t_start = time.perf_counter()
                try:
                    result = await self.execute_task(task)
                    duration = time.perf_counter() - t_start
                    await self.broker.complete_task(
                        task_id=task.task_id,
                        result=result,
                        worker_id=self.worker_id,
                        duration_seconds=duration,
                    )
                except asyncio.CancelledError:
                    duration = time.perf_counter() - t_start
                    await self.broker.fail_task(
                        task_id=task.task_id,
                        error="Worker node cancelled during task execution",
                        worker_id=self.worker_id,
                        duration_seconds=duration,
                    )
                    raise
                except Exception as exc:
                    duration = time.perf_counter() - t_start
                    logger.error(
                        f"Task {task.task_id} failed on worker [{self.worker_id}]: {exc}",
                        exc_info=True,
                    )
                    await self.broker.fail_task(
                        task_id=task.task_id,
                        error=str(exc),
                        worker_id=self.worker_id,
                        duration_seconds=duration,
                    )
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(
                    f"Unexpected error in worker [{self.worker_id}] slot {worker_slot}: {e}"
                )
                await asyncio.sleep(0.5)

    async def execute_task(self, task: ScanTask) -> dict[str, Any]:
        """
        Execute target audit based on task type and return serialized results.
        """
        target = task.target
        params = task.params
        clean_host = extract_base_target(target)
        web_url = target if "://" in target else f"https://{target}"

        if task.task_type == TaskType.PORT_SCAN:
            ports_spec = params.get("ports", "top20")
            port_list = parse_port_range(ports_spec) if isinstance(ports_spec, str) else ports_spec
            host = await scan_host_ports(
                ip=clean_host,
                ports=port_list,
                timeout=params.get("timeout", 1.5),
                concurrency=params.get("concurrency", 50),
            )
            return {"host_finding": host.model_dump(mode="json")}

        elif task.task_type == TaskType.WEB_AUDIT:
            web_report = await audit_web_target(
                target_url=web_url,
                headers=params.get("headers"),
                cookies=params.get("cookies"),
                timeout=params.get("timeout", 8.0),
            )
            return {"web_audit": web_report.model_dump(mode="json")}

        elif task.task_type == TaskType.CRYPTO_AUDIT:
            tls_auditor = AsyncTlsAuditor(
                timeout=params.get("timeout", 5.0),
            )
            port = params.get("port", 443)
            tls_report = await tls_auditor.audit(clean_host, port_override=port)
            return {"tls_audit": tls_report.model_dump(mode="json")}

        elif task.task_type == TaskType.SECRET_AUDIT:
            from pathlib import Path

            scanner_target = target if Path(target).is_file() else web_url
            sec_scanner = AsyncSecretScanner(
                target=scanner_target,
                timeout=params.get("timeout", 8.0),
                concurrency=params.get("concurrency", 10),
                headers=params.get("headers"),
                cookies=params.get("cookies"),
            )
            sec_report = await sec_scanner.run()
            return {"secret_scan": sec_report.model_dump(mode="json")}

        elif task.task_type == TaskType.CLOUD_AUDIT:
            cloud_auditor = AsyncCloudAuditor()
            cloud_report = await cloud_auditor.audit(
                target=clean_host,
                check_buckets=params.get("check_buckets", True),
                check_containers=params.get("check_containers", True),
                check_imds=params.get("check_imds", True),
            )
            return {"cloud_audit": cloud_report.model_dump(mode="json")}

        elif task.task_type == TaskType.FUZZ_AUDIT:
            fuzz_engine = AsyncFuzzEngine(
                target_url=web_url,
                timeout=params.get("timeout", 8.0),
                concurrency=params.get("concurrency", 5),
                headers=params.get("headers"),
                cookies=params.get("cookies"),
            )
            fuzz_report = await fuzz_engine.run()
            return {"fuzz_findings": [f.model_dump(mode="json") for f in fuzz_report.findings]}

        elif task.task_type == TaskType.DNS_AUDIT:
            dns_report, dns_findings = await audit_dns_target(
                target=clean_host,
                timeout=params.get("timeout", 4.0),
            )
            return {
                "dns_audit": dns_report.model_dump(mode="json"),
                "dns_findings": [f.model_dump(mode="json") for f in dns_findings],
            }

        elif task.task_type == TaskType.WAF_AUDIT:
            waf_report, waf_findings = await audit_waf_target(
                target_url=web_url,
                timeout=params.get("timeout", 6.0),
                headers=params.get("headers"),
                cookies=params.get("cookies"),
            )
            return {
                "waf_audit": waf_report.model_dump(mode="json"),
                "waf_findings": [f.model_dump(mode="json") for f in waf_findings],
            }

        elif task.task_type == TaskType.CRAWL_AUDIT:
            crawler = AsyncCrawlerEngine(
                target_url=web_url,
                max_depth=params.get("max_depth", 2),
                max_urls=params.get("max_urls", params.get("max_pages", 20)),
                timeout=params.get("timeout", 8.0),
                headers=params.get("headers"),
                cookies=params.get("cookies"),
            )
            crawl_report = await crawler.crawl()
            return {"crawl_audit": crawl_report.model_dump(mode="json")}

        elif task.task_type == TaskType.TEMPLATE_AUDIT:
            from netspecter.templates.loader import TemplateLoader
            from netspecter.templates.runner import TemplateEngine

            loader = TemplateLoader()
            templates = loader.load_builtin_templates()
            tmpl_engine = TemplateEngine(
                base_url=web_url,
                templates=templates,
                timeout=params.get("timeout", 8.0),
                headers=params.get("headers"),
                cookies=params.get("cookies"),
            )
            template_rep = await tmpl_engine.run()
            findings_dump = [f.model_dump(mode="json") for f in template_rep.findings]
            return {
                "template_report": template_rep.model_dump(mode="json"),
                "template_findings": findings_dump,
                "fuzz_findings": findings_dump,
            }

        elif task.task_type == TaskType.FULL_SCAN:
            results: dict[str, Any] = {}

            # 1. DNS audit
            try:
                dns_res, dns_findings = await audit_dns_target(
                    target=clean_host,
                    timeout=params.get("timeout", 4.0),
                )
                results["dns_audit"] = dns_res.model_dump(mode="json")
                results["dns_findings"] = [f.model_dump(mode="json") for f in dns_findings]
            except Exception as e:
                logger.debug(f"Full scan DNS probe skipped: {e}")

            # 2. WAF audit
            try:
                waf_res, waf_findings = await audit_waf_target(
                    target_url=web_url,
                    timeout=params.get("timeout", 5.0),
                )
                results["waf_audit"] = waf_res.model_dump(mode="json")
                results["waf_findings"] = [f.model_dump(mode="json") for f in waf_findings]
            except Exception as e:
                logger.debug(f"Full scan WAF probe skipped: {e}")

            # 3. Port scan
            try:
                ports_spec = params.get("ports", "top20")
                port_list = (
                    parse_port_range(ports_spec) if isinstance(ports_spec, str) else ports_spec
                )
                host = await scan_host_ports(
                    ip=clean_host,
                    ports=port_list,
                    timeout=params.get("timeout", 1.0),
                    concurrency=params.get("concurrency", 50),
                )
                results["host_finding"] = host.model_dump(mode="json")
            except Exception as e:
                logger.debug(f"Full scan Port scan skipped: {e}")

            # 4. Web audit
            try:
                web_res = await audit_web_target(
                    target_url=web_url,
                    timeout=params.get("timeout", 8.0),
                )
                results["web_audit"] = web_res.model_dump(mode="json")
            except Exception as e:
                logger.debug(f"Full scan Web audit fallback to http: {e}")
                if "https://" in web_url:
                    try:
                        web_res = await audit_web_target(
                            target_url=web_url.replace("https://", "http://"),
                            timeout=params.get("timeout", 8.0),
                        )
                        results["web_audit"] = web_res.model_dump(mode="json")
                    except Exception:
                        pass

            # 5. TLS Crypto audit
            try:
                tls_auditor = AsyncTlsAuditor(timeout=params.get("timeout", 5.0))
                tls_res = await tls_auditor.audit(clean_host, port_override=443)
                results["tls_audit"] = tls_res.model_dump(mode="json")
            except Exception as e:
                logger.debug(f"Full scan TLS probe skipped: {e}")

            # 6. Cloud probe
            try:
                cloud_auditor = AsyncCloudAuditor()
                cloud_res = await cloud_auditor.audit(target=clean_host)
                results["cloud_audit"] = cloud_res.model_dump(mode="json")
            except Exception as e:
                logger.debug(f"Full scan Cloud probe skipped: {e}")

            # 7. Secret probe
            try:
                secret_scanner = AsyncSecretScanner(target=web_url)
                secret_res = await secret_scanner.run()
                results["secret_scan"] = secret_res.model_dump(mode="json")
            except Exception as e:
                logger.debug(f"Full scan Secret probe skipped: {e}")

            return results

        else:
            raise ValueError(f"Unsupported task type: {task.task_type}")
