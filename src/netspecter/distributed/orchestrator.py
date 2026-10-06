"""
NetSpecter Distributed Swarm Orchestrator.
Coordinates end-to-end multi-agent scanning sessions, supporting both autonomous
in-process worker swarms and remote distributed cluster deployments.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from netspecter.distributed.broker import BaseTaskBroker, create_broker
from netspecter.distributed.coordinator import DistributedCoordinator
from netspecter.distributed.models import (
    DistributedJobConfig,
    DistributedJobReport,
    ShardingMode,
    TaskType,
    WorkerNode,
)
from netspecter.distributed.worker import DistributedWorker

logger = logging.getLogger("netspecter.distributed.orchestrator")


async def run_distributed_campaign(
    targets: list[str],
    task_types: list[TaskType] | None = None,
    workers_count: int = 3,
    concurrency_per_worker: int = 1,
    broker: BaseTaskBroker | None = None,
    broker_url: str = "memory://",
    sharding_mode: ShardingMode = ShardingMode.ROUND_ROBIN,
    timeout_seconds: float = 120.0,
    profile_params: dict[str, Any] | None = None,
    progress_callback: Callable[[int, int, list[WorkerNode]], None] | None = None,
    spawn_local_workers: bool = True,
) -> DistributedJobReport:
    """
    Execute a distributed security scanning campaign across targets.

    Args:
        targets: Target hostnames, IPs, or URLs to audit.
        task_types: Types of audits to perform (defaults to FULL_SCAN).
        workers_count: Number of worker nodes to spawn if spawn_local_workers is True.
        concurrency_per_worker: Concurrent task slots per worker node.
        broker: Pre-configured BaseTaskBroker instance, or None to use broker_url.
        broker_url: URL for broker (memory:// or redis://...).
        sharding_mode: Target partitioning strategy.
        timeout_seconds: Maximum duration before aborting.
        profile_params: Execution parameters passed to audit engines.
        progress_callback: Optional progress hook (completed, total, workers).
        spawn_local_workers: If True, boots up workers in background; if False, expects remote workers.
    """
    active_broker = broker or create_broker(broker_url)
    await active_broker.connect()

    config = DistributedJobConfig(
        title=f"Multi-Agent Scan ({len(targets)} targets)",
        targets=targets,
        task_types=task_types or [TaskType.FULL_SCAN],
        sharding_mode=sharding_mode,
        task_timeout_seconds=timeout_seconds,
        broker_url=broker_url,
        profile_params=profile_params or {},
    )

    coordinator = DistributedCoordinator(config=config, broker=active_broker)

    # Initialize and enqueue tasks
    await coordinator.initialize_job()

    workers: list[DistributedWorker] = []
    if spawn_local_workers:
        for i in range(workers_count):
            worker = DistributedWorker(
                broker=active_broker,
                worker_id=f"agent-node-{i + 1}",
                capabilities=config.task_types,
                concurrency=concurrency_per_worker,
            )
            await worker.start()
            workers.append(worker)

    try:
        report = await coordinator.wait_for_completion(
            progress_callback=progress_callback,
            poll_interval=0.5,
        )
        return report
    finally:
        if spawn_local_workers:
            for w in workers:
                await w.stop()
        if broker is None:
            # We created this broker instance, so disconnect it
            await active_broker.disconnect()
