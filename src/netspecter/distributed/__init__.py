"""
NetSpecter Distributed / Multi-Agent Scanning Motor & Worker Orchestration.
Package providing cluster state tracking, sharding, broker abstractions,
autonomous worker nodes, and master coordinator.
"""

from __future__ import annotations

from netspecter.distributed.broker import (
    BaseTaskBroker,
    InMemoryTaskBroker,
    RedisTaskBroker,
    create_broker,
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

__all__ = [
    "BaseTaskBroker",
    "DistributedCoordinator",
    "DistributedJobConfig",
    "DistributedJobReport",
    "DistributedWorker",
    "InMemoryTaskBroker",
    "RedisTaskBroker",
    "ScanTask",
    "ShardingMode",
    "TargetPartitioner",
    "TaskStatus",
    "TaskType",
    "WorkerNode",
    "WorkerState",
    "create_broker",
    "group_targets_by_domain",
    "run_distributed_campaign",
]
