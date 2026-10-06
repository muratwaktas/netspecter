"""
NetSpecter Distributed / Multi-Agent Scanning Engine Tests.
Verifies task broker abstractions, worker node life-cycles, heartbeats,
target sharding strategies, coordinator aggregation, and CLI orchestrations.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from typer.testing import CliRunner

from netspecter.cli.main import app
from netspecter.core.models import (
    HostFinding,
    PortFinding,
    PortStatus,
    RiskSeverity,
    WebAuditReport,
    WebFinding,
)
from netspecter.crypto.models import (
    TlsAuditReport,
    TlsFinding,
    TlsFindingType,
)
from netspecter.distributed.broker import (
    InMemoryTaskBroker,
    RedisTaskBroker,
)
from netspecter.distributed.coordinator import DistributedCoordinator
from netspecter.distributed.models import (
    DistributedJobConfig,
    DistributedJobReport,
    ScanTask,
    ShardingMode,
    TaskStatus,
    TaskType,
    WorkerNode,
    WorkerState,
)
from netspecter.distributed.orchestrator import run_distributed_campaign
from netspecter.distributed.sharding import TargetPartitioner, group_targets_by_domain
from netspecter.distributed.worker import DistributedWorker


def test_distributed_models_lifecycle():
    """Verify ScanTask state transitions and retry thresholding."""
    task = ScanTask(
        task_id="test-task-1",
        job_id="job-100",
        task_type=TaskType.WEB_AUDIT,
        target="https://example.com",
        max_retries=2,
    )
    assert task.status == TaskStatus.PENDING
    assert not task.is_terminal

    # Claim
    task.mark_claimed("worker-alpha")
    assert task.status == TaskStatus.CLAIMED
    assert task.worker_id == "worker-alpha"

    # Run
    task.mark_running()
    assert task.status == TaskStatus.RUNNING

    # Fail first time (retry should be True)
    can_retry = task.mark_failed("Connection reset", duration_seconds=1.2)
    assert can_retry is True
    assert task.status == TaskStatus.PENDING
    assert task.retry_count == 1
    assert task.worker_id is None

    # Fail second time (retry should be True since retry_count 2 <= max_retries 2)
    can_retry = task.mark_failed("Connection reset 2")
    assert can_retry is True
    assert task.status == TaskStatus.PENDING
    assert task.retry_count == 2

    # Fail third time (exceeds max_retries)
    can_retry = task.mark_failed("Fatal crash")
    assert can_retry is False
    assert task.status == TaskStatus.FAILED
    assert task.is_terminal is True


def test_worker_node_health_and_heartbeat():
    """Verify worker node heartbeat tracking and dead timeout detection."""
    node = WorkerNode(worker_id="worker-test-1", hostname="node-1")
    assert node.state == WorkerState.IDLE
    assert node.is_alive(timeout_seconds=5.0) is True

    # Set heartbeat back in time
    node.last_heartbeat = datetime.now(UTC) - timedelta(seconds=20)
    assert node.is_alive(timeout_seconds=15.0) is False

    # Update heartbeat
    node.update_heartbeat()
    assert node.is_alive(timeout_seconds=5.0) is True


@pytest.mark.asyncio
async def test_in_memory_task_broker_operations():
    """Verify in-memory broker task enqueueing, claiming, completion, and queue size."""
    broker = InMemoryTaskBroker()
    await broker.connect()

    worker = WorkerNode(worker_id="w-1", capabilities=[TaskType.PORT_SCAN, TaskType.WEB_AUDIT])
    await broker.register_heartbeat(worker)

    active_workers = await broker.get_active_workers()
    assert len(active_workers) == 1
    assert active_workers[0].worker_id == "w-1"

    # Submit tasks
    t1 = ScanTask(task_id="t1", target="example.com", task_type=TaskType.PORT_SCAN)
    t2 = ScanTask(task_id="t2", target="api.example.com", task_type=TaskType.CRYPTO_AUDIT)
    await broker.submit_tasks([t1, t2])

    assert await broker.get_queue_size() == 2
    assert await broker.get_queue_size(TaskType.PORT_SCAN) == 1

    # Claim matching task
    claimed = await broker.claim_task("w-1", capabilities=worker.capabilities, timeout=0.1)
    assert claimed is not None
    assert claimed.task_id == "t1"
    assert claimed.status == TaskStatus.CLAIMED

    # Try to claim again - t2 is CRYPTO_AUDIT, which w-1 doesn't have capability for
    unclaimed = await broker.claim_task("w-1", capabilities=worker.capabilities, timeout=0.05)
    assert unclaimed is None

    # Complete t1
    await broker.complete_task(
        "t1", result={"open_ports": [80, 443]}, worker_id="w-1", duration_seconds=0.8
    )
    completed_task = await broker.get_task("t1")
    assert completed_task is not None
    assert completed_task.status == TaskStatus.COMPLETED
    assert completed_task.result == {"open_ports": [80, 443]}

    await broker.disconnect()


@pytest.mark.asyncio
async def test_in_memory_broker_dead_worker_reclaim():
    """Verify coordinator / broker recovers tasks abandoned by crashed worker nodes."""
    broker = InMemoryTaskBroker()
    await broker.connect()

    worker = WorkerNode(worker_id="w-crashed")
    await broker.register_heartbeat(worker)

    task = ScanTask(task_id="t-reclaim", target="test.org", task_type=TaskType.WEB_AUDIT)
    await broker.submit_task(task)

    claimed = await broker.claim_task("w-crashed", timeout=0.1)
    assert claimed is not None
    assert claimed.task_id == "t-reclaim"

    # Simulate worker crash (heartbeat 30 seconds ago)
    broker._workers["w-crashed"].last_heartbeat = datetime.now(UTC) - timedelta(seconds=30)

    # Sweep dead workers
    recovered = await broker.sweep_dead_workers(timeout_seconds=10.0)
    assert "t-reclaim" in recovered

    reclaimed_task = await broker.get_task("t-reclaim")
    assert reclaimed_task is not None
    assert reclaimed_task.status == TaskStatus.PENDING
    assert reclaimed_task.retry_count == 1

    await broker.disconnect()


def test_sharding_strategies():
    """Verify target grouping and task sharding partitioners."""
    targets = [
        "https://api.example.com",
        "sub.example.com",
        "https://admin.otherdomain.org",
        "192.168.1.50",
    ]

    # Domain grouping
    groups = group_targets_by_domain(targets)
    assert "example.com" in groups
    assert len(groups["example.com"]) == 2
    assert "otherdomain.org" in groups

    # Round-robin sharding config
    cfg_rr = DistributedJobConfig(
        job_id="job-rr",
        targets=targets,
        task_types=[TaskType.PORT_SCAN, TaskType.WEB_AUDIT],
        sharding_mode=ShardingMode.ROUND_ROBIN,
    )
    partitioner_rr = TargetPartitioner(cfg_rr)
    tasks_rr = partitioner_rr.generate_tasks()
    # 4 targets * 2 task types = 8 tasks
    assert len(tasks_rr) == 8

    # Domain group sharding config
    cfg_dg = DistributedJobConfig(
        job_id="job-dg",
        targets=targets,
        task_types=[TaskType.FULL_SCAN],
        sharding_mode=ShardingMode.DOMAIN_GROUP,
    )
    partitioner_dg = TargetPartitioner(cfg_dg)
    tasks_dg = partitioner_dg.generate_tasks()
    assert len(tasks_dg) == 4
    for t in tasks_dg:
        assert "domain_group" in t.params


@pytest.mark.asyncio
async def test_distributed_worker_task_routing():
    """Verify DistributedWorker maps task types to audit engine routines."""
    broker = InMemoryTaskBroker()
    await broker.connect()

    worker = DistributedWorker(broker=broker, worker_id="w-mock", concurrency=1)

    # 1. Test PORT_SCAN routing
    with patch(
        "netspecter.distributed.worker.scan_host_ports", new_callable=AsyncMock
    ) as mock_scan:
        mock_scan.return_value = HostFinding(
            ip="192.168.1.1",
            hostname="test.local",
            ports=[PortFinding(port=80, protocol="tcp", status=PortStatus.OPEN)],
        )

        task_port = ScanTask(
            task_id="t-p1",
            target="192.168.1.1",
            task_type=TaskType.PORT_SCAN,
            params={"ports": "80"},
        )
        res = await worker.execute_task(task_port)
        assert "host_finding" in res
        assert res["host_finding"]["ip"] == "192.168.1.1"

    # 2. Test WEB_AUDIT routing
    with patch(
        "netspecter.distributed.worker.audit_web_target", new_callable=AsyncMock
    ) as mock_web:
        mock_web.return_value = WebAuditReport(
            target_url="https://example.com",
            status_code=200,
            findings=[
                WebFinding(
                    category="Headers",
                    title="Missing CSP",
                    severity=RiskSeverity.MEDIUM,
                    endpoint="https://example.com",
                    description="No CSP header",
                    remediation="Add CSP",
                )
            ],
        )

        task_web = ScanTask(
            task_id="t-w1",
            target="https://example.com",
            task_type=TaskType.WEB_AUDIT,
        )
        res_web = await worker.execute_task(task_web)
        assert "web_audit" in res_web
        assert len(res_web["web_audit"]["findings"]) == 1

    # 3. Test CRYPTO_AUDIT routing
    with patch(
        "netspecter.distributed.worker.AsyncTlsAuditor.audit", new_callable=AsyncMock
    ) as mock_tls:
        mock_tls.return_value = TlsAuditReport(
            host="secure.example.com",
            port=443,
            overall_grade="A+",
            findings=[],
        )

        task_tls = ScanTask(
            task_id="t-tls1",
            target="secure.example.com",
            task_type=TaskType.CRYPTO_AUDIT,
        )
        res_tls = await worker.execute_task(task_tls)
        assert "tls_audit" in res_tls
        assert res_tls["tls_audit"]["overall_grade"] == "A+"

    # 4. Test SECRET_AUDIT routing
    with patch(
        "netspecter.distributed.worker.AsyncSecretScanner.run", new_callable=AsyncMock
    ) as mock_sec:
        from netspecter.secrets.models import SecretScanReport

        mock_sec.return_value = SecretScanReport(
            target="https://example.com", total_scanned_items=1
        )
        task_sec = ScanTask(
            task_id="t-sec", target="https://example.com", task_type=TaskType.SECRET_AUDIT
        )
        res_sec = await worker.execute_task(task_sec)
        assert "secret_scan" in res_sec

    # 5. Test CLOUD_AUDIT routing
    with patch(
        "netspecter.distributed.worker.AsyncCloudAuditor.audit", new_callable=AsyncMock
    ) as mock_cloud:
        from netspecter.cloud.models import CloudAuditReport

        mock_cloud.return_value = CloudAuditReport(target="example.com")
        task_cloud = ScanTask(
            task_id="t-cloud", target="example.com", task_type=TaskType.CLOUD_AUDIT
        )
        res_cloud = await worker.execute_task(task_cloud)
        assert "cloud_audit" in res_cloud

    # 6. Test FUZZ_AUDIT routing
    with patch(
        "netspecter.distributed.worker.AsyncFuzzEngine.run", new_callable=AsyncMock
    ) as mock_fuzz:
        from netspecter.fuzzer.models import FuzzReport

        mock_fuzz.return_value = FuzzReport(
            target="https://example.com", parameters_tested=1, requests_sent=1
        )
        task_fuzz = ScanTask(
            task_id="t-fuzz", target="https://example.com", task_type=TaskType.FUZZ_AUDIT
        )
        res_fuzz = await worker.execute_task(task_fuzz)
        assert "fuzz_findings" in res_fuzz

    # 7. Test DNS_AUDIT routing
    with patch(
        "netspecter.distributed.worker.audit_dns_target", new_callable=AsyncMock
    ) as mock_dns:
        from netspecter.core.models import DnsAuditReport

        mock_dns.return_value = (DnsAuditReport(domain="example.com"), [])
        task_dns = ScanTask(task_id="t-dns", target="example.com", task_type=TaskType.DNS_AUDIT)
        res_dns = await worker.execute_task(task_dns)
        assert "dns_audit" in res_dns
        assert "dns_findings" in res_dns

    # 8. Test WAF_AUDIT routing
    with patch(
        "netspecter.distributed.worker.audit_waf_target", new_callable=AsyncMock
    ) as mock_waf:
        from netspecter.core.models import WafAuditReport

        mock_waf.return_value = (WafAuditReport(target_url="https://example.com"), [])
        task_waf = ScanTask(
            task_id="t-waf", target="https://example.com", task_type=TaskType.WAF_AUDIT
        )
        res_waf = await worker.execute_task(task_waf)
        assert "waf_audit" in res_waf
        assert "waf_findings" in res_waf

    # 9. Test CRAWL_AUDIT routing
    with patch(
        "netspecter.distributed.worker.AsyncCrawlerEngine.crawl", new_callable=AsyncMock
    ) as mock_crawl:
        from netspecter.core.models import CrawlAuditReport

        mock_crawl.return_value = CrawlAuditReport(
            target_url="https://example.com", base_domain="example.com"
        )
        task_crawl = ScanTask(
            task_id="t-crawl", target="https://example.com", task_type=TaskType.CRAWL_AUDIT
        )
        res_crawl = await worker.execute_task(task_crawl)
        assert "crawl_audit" in res_crawl

    await broker.disconnect()


@pytest.mark.asyncio
async def test_coordinator_aggregation_and_deduplication():
    """Verify coordinator aggregates multi-node results and recalculates metrics."""
    broker = InMemoryTaskBroker()
    await broker.connect()

    config = DistributedJobConfig(
        job_id="job-agg",
        targets=["site-a.com", "site-b.com"],
        task_types=[TaskType.WEB_AUDIT, TaskType.CRYPTO_AUDIT],
    )
    coordinator = DistributedCoordinator(config=config, broker=broker)

    # Simulate completed tasks
    finding_duplicate = WebFinding(
        category="Headers",
        title="Missing X-Frame-Options",
        severity=RiskSeverity.LOW,
        endpoint="https://site-a.com",
        description="Clickjacking risk",
        remediation="Set DENY",
    )

    t1 = ScanTask(
        task_id="task-1",
        job_id="job-agg",
        target="site-a.com",
        status=TaskStatus.COMPLETED,
        result={
            "host_finding": HostFinding(
                ip="1.2.3.4",
                ports=[PortFinding(port=80, protocol="tcp", status=PortStatus.OPEN)],
            ).model_dump(mode="json"),
            "web_audit": WebAuditReport(
                target_url="https://site-a.com",
                findings=[finding_duplicate],
            ).model_dump(mode="json"),
        },
    )

    tls_finding = TlsFinding(
        finding_type=TlsFindingType.DEPRECATED_PROTOCOL,
        title="Deprecated TLS Protocol",
        severity=RiskSeverity.HIGH,
        target="site-a.com:443",
        description="TLS 1.0 enabled",
        evidence="Protocol TLSv1.0",
        remediation="Upgrade to TLS 1.3",
    )
    t2 = ScanTask(
        task_id="task-2",
        job_id="job-agg",
        target="site-a.com",
        status=TaskStatus.COMPLETED,
        result={
            "tls_audit": TlsAuditReport(
                host="site-a.com",
                overall_grade="F",
                findings=[tls_finding],
            ).model_dump(mode="json")
        },
    )

    # Task 3 has identical web finding to test deduplication
    t3 = ScanTask(
        task_id="task-3",
        job_id="job-agg",
        target="site-a.com",
        status=TaskStatus.COMPLETED,
        result={
            "web_audit": WebAuditReport(
                target_url="https://site-a.com",
                findings=[finding_duplicate],
            ).model_dump(mode="json"),
        },
    )

    report: DistributedJobReport = coordinator._aggregate_report(
        tasks=[t1, t2, t3],
        workers=[WorkerNode(worker_id="w1"), WorkerNode(worker_id="w2")],
        duration=1.5,
    )

    assert report.total_tasks == 3
    assert report.completed_tasks == 3
    assert report.failed_tasks == 0
    assert report.success_rate == 100.0
    assert len(report.participating_workers) == 2

    # Deduplication check: finding_duplicate appeared in t1 and t3, but should only appear once
    # plus the tls_finding converted to WebFinding
    assert len(report.all_findings) == 2
    assert report.high_findings_count == 1
    assert report.low_findings_count == 1

    # NetSpecterReport summary check
    net_report = report.aggregated_report
    assert len(net_report.hosts) == 1
    assert net_report.summary.open_ports_count == 1
    assert net_report.summary.high_findings == 1

    await broker.disconnect()


@pytest.mark.asyncio
async def test_end_to_end_autonomous_campaign():
    """Verify run_distributed_campaign spawns in-process agent swarm and completes."""
    targets = ["test1.local", "test2.local"]

    with (
        patch("netspecter.distributed.worker.scan_host_ports", new_callable=AsyncMock) as m_scan,
        patch("netspecter.distributed.worker.audit_web_target", new_callable=AsyncMock) as m_web,
    ):
        m_scan.return_value = HostFinding(
            ip="127.0.0.1",
            ports=[PortFinding(port=443, status=PortStatus.OPEN)],
        )
        m_web.return_value = WebAuditReport(
            target_url="https://test1.local",
            findings=[],
        )

        report = await run_distributed_campaign(
            targets=targets,
            task_types=[TaskType.PORT_SCAN],
            workers_count=2,
            concurrency_per_worker=1,
            broker_url="memory://",
            timeout_seconds=10.0,
        )

        assert report.total_tasks == 2
        assert report.completed_tasks == 2
        assert report.failed_tasks == 0
        assert report.success_rate == 100.0
        assert len(report.tasks) == 2


@pytest.mark.asyncio
async def test_redis_broker_mock():
    """Verify RedisTaskBroker commands execute correctly via mocked redis.asyncio."""
    broker = RedisTaskBroker(redis_url="redis://fake-host:6379/0")

    mock_redis = MagicMock()
    mock_pipeline = MagicMock()
    mock_pipeline.set = MagicMock()
    mock_pipeline.sadd = MagicMock()
    mock_pipeline.lpush = MagicMock()
    mock_pipeline.execute = AsyncMock(return_value=[True, True, True])
    mock_redis.pipeline = MagicMock(return_value=mock_pipeline)
    mock_redis.ping = AsyncMock(return_value=True)
    mock_redis.aclose = AsyncMock()
    broker._redis = mock_redis

    task = ScanTask(task_id="redis-t1", target="target.com", task_type=TaskType.WEB_AUDIT)
    await broker.submit_task(task)

    mock_redis.pipeline.assert_called_once()
    mock_pipeline.execute.assert_called_once()

    await broker.disconnect()
    mock_redis.aclose.assert_called_once()


def test_cli_cluster_help():
    """Verify cluster Typer commands and options are properly registered."""
    runner = CliRunner()
    result = runner.invoke(app, ["cluster", "--help"])
    assert result.exit_code == 0
    assert "run" in result.stdout
    assert "master" in result.stdout
    assert "worker" in result.stdout
    assert "status" in result.stdout


def test_cli_cluster_run_invocation():
    """Verify cluster run command executes and displays tables."""
    runner = CliRunner()

    with patch(
        "netspecter.cli.commands.distributed.run_distributed_campaign", new_callable=AsyncMock
    ) as mock_run:
        from netspecter.core.models import NetSpecterReport

        mock_net_report = NetSpecterReport(target="example.com")
        mock_job_report = DistributedJobReport(
            job_id="job-cli-test",
            title="Test Run",
            duration_seconds=1.2,
            total_tasks=1,
            completed_tasks=1,
            failed_tasks=0,
            aggregated_report=mock_net_report,
            participating_workers=[WorkerNode(worker_id="node-cli-1")],
            tasks=[ScanTask(task_id="t1", target="example.com", status=TaskStatus.COMPLETED)],
        )
        mock_run.return_value = mock_job_report

        res = runner.invoke(app, ["cluster", "run", "example.com", "--workers", "1"])
        assert res.exit_code == 0
        assert "Distributed Cluster Campaign Summary" in res.stdout


def test_group_targets_by_domain_second_level_tlds():
    """Verify domains with second-level TLDs (co.uk, com.tr) are correctly partitioned."""
    targets = [
        "https://sub1.example.co.uk/path",
        "https://sub2.example.co.uk",
        "http://app.target.com.tr",
        "plain.example.com",
    ]
    groups = group_targets_by_domain(targets)
    assert "example.co.uk" in groups
    assert len(groups["example.co.uk"]) == 2
    assert "target.com.tr" in groups
    assert len(groups["target.com.tr"]) == 1
    assert "example.com" in groups


@pytest.mark.asyncio
async def test_coordinator_multi_target_crawl_merging():
    """Verify multiple crawl tasks merge endpoints and retain all findings without dropping."""
    from netspecter.core.models import CrawlAuditReport, DiscoveredEndpoint, WebFinding

    broker = InMemoryTaskBroker()
    await broker.connect()

    cfg = DistributedJobConfig(
        job_id="job-crawl-merge",
        targets=["site-a.com", "site-b.com"],
        task_types=[TaskType.CRAWL_AUDIT],
    )
    coord = DistributedCoordinator(cfg, broker)

    t1 = ScanTask(
        task_id="t-c1",
        job_id="job-crawl-merge",
        target="site-a.com",
        task_type=TaskType.CRAWL_AUDIT,
        status=TaskStatus.COMPLETED,
        result={
            "crawl_audit": CrawlAuditReport(
                target_url="https://site-a.com",
                base_domain="site-a.com",
                total_crawled=5,
                endpoints=[DiscoveredEndpoint(url="https://site-a.com/login")],
                findings=[
                    WebFinding(
                        category="Crawler",
                        title="Exposure A",
                        severity=RiskSeverity.MEDIUM,
                        endpoint="https://site-a.com/login",
                        description="Desc A",
                        remediation="Fix A",
                    )
                ],
            ).model_dump(mode="json")
        },
    )

    t2 = ScanTask(
        task_id="t-c2",
        job_id="job-crawl-merge",
        target="site-b.com",
        task_type=TaskType.CRAWL_AUDIT,
        status=TaskStatus.COMPLETED,
        result={
            "crawl_audit": CrawlAuditReport(
                target_url="https://site-b.com",
                base_domain="site-b.com",
                total_crawled=8,
                endpoints=[DiscoveredEndpoint(url="https://site-b.com/admin")],
                findings=[
                    WebFinding(
                        category="Crawler",
                        title="Exposure B",
                        severity=RiskSeverity.HIGH,
                        endpoint="https://site-b.com/admin",
                        description="Desc B",
                        remediation="Fix B",
                    )
                ],
            ).model_dump(mode="json")
        },
    )

    report = coord._aggregate_report(tasks=[t1, t2], workers=[], duration=2.5)

    assert report.aggregated_report.crawl_audit is not None
    assert len(report.aggregated_report.crawl_audit.endpoints) == 2
    assert report.aggregated_report.crawl_audit.total_crawled == 13
    assert len(report.all_findings) == 2
    titles = [f.title for f in report.all_findings]
    assert "Exposure A" in titles
    assert "Exposure B" in titles
    assert report.high_findings_count == 1
    assert report.medium_findings_count == 1

    await broker.disconnect()


@pytest.mark.asyncio
async def test_distributed_worker_url_port_scan_normalization():
    """Verify worker normalizes URL targets to hostnames for port scanning without crashing."""
    broker = InMemoryTaskBroker()
    await broker.connect()

    worker = DistributedWorker(broker=broker, worker_id="w-norm")

    with patch(
        "netspecter.distributed.worker.scan_host_ports", new_callable=AsyncMock
    ) as mock_ports:
        mock_ports.return_value = HostFinding(ip="10.0.0.1", hostname="10.0.0.1", ports=[])

        # Target with full URL and path
        task = ScanTask(
            task_id="t-norm-port",
            target="https://10.0.0.1:8443/api/v1",
            task_type=TaskType.PORT_SCAN,
        )
        res = await worker.execute_task(task)
        assert "host_finding" in res

        # Assert scan_host_ports was called with clean hostname '10.0.0.1', NOT 'https://...'
        mock_ports.assert_called_once()
        called_ip = mock_ports.call_args.kwargs.get("ip")
        assert called_ip == "10.0.0.1"

    await broker.disconnect()

