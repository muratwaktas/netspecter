"""
NetSpecter Distributed / Multi-Agent Scanning Models.
Defines strongly-typed Pydantic v2 schemas for tasks, worker nodes,
job configurations, cluster health, and aggregated distributed reports.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field

from netspecter.core.models import NetSpecterReport, RiskSeverity, WebFinding


class TaskStatus(StrEnum):
    """Lifecycle status of an individual distributed scan task."""

    PENDING = "PENDING"
    CLAIMED = "CLAIMED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    CANCELLED = "CANCELLED"

    @property
    def color(self) -> str:
        colors = {
            TaskStatus.PENDING: "bright_cyan",
            TaskStatus.CLAIMED: "yellow",
            TaskStatus.RUNNING: "bright_yellow",
            TaskStatus.COMPLETED: "bright_green",
            TaskStatus.FAILED: "bright_red",
            TaskStatus.TIMEOUT: "magenta",
            TaskStatus.CANCELLED: "dim",
        }
        return colors.get(self, "white")


class TaskType(StrEnum):
    """Categorization of audit activities distributed to worker nodes."""

    FULL_SCAN = "full_scan"
    PORT_SCAN = "port_scan"
    WEB_AUDIT = "web_audit"
    CRYPTO_AUDIT = "crypto_audit"
    FUZZ_AUDIT = "fuzz_audit"
    SECRET_AUDIT = "secret_audit"
    CLOUD_AUDIT = "cloud_audit"
    TEMPLATE_AUDIT = "template_audit"
    DNS_AUDIT = "dns_audit"
    WAF_AUDIT = "waf_audit"
    CRAWL_AUDIT = "crawl_audit"


class WorkerState(StrEnum):
    """Current operational condition of a worker node."""

    IDLE = "IDLE"
    BUSY = "BUSY"
    UNHEALTHY = "UNHEALTHY"
    OFFLINE = "OFFLINE"

    @property
    def color(self) -> str:
        colors = {
            WorkerState.IDLE: "bright_green",
            WorkerState.BUSY: "bright_yellow",
            WorkerState.UNHEALTHY: "bright_red",
            WorkerState.OFFLINE: "dim white",
        }
        return colors.get(self, "white")


class ScanTask(BaseModel):
    """An atomic unit of work assigned to a distributed worker."""

    task_id: str = Field(default_factory=lambda: str(uuid4()))
    job_id: str = Field(default_factory=lambda: str(uuid4()))
    task_type: TaskType = TaskType.FULL_SCAN
    target: str
    status: TaskStatus = TaskStatus.PENDING
    worker_id: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    duration_seconds: float = 0.0
    retry_count: int = 0
    max_retries: int = 3
    params: dict[str, Any] = Field(default_factory=dict)
    result: dict[str, Any] | None = None
    error_message: str | None = None

    @property
    def is_terminal(self) -> bool:
        """Whether the task has reached a finalized non-executable state."""
        return self.status in {TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.CANCELLED}

    def mark_claimed(self, worker_id: str) -> None:
        """Transition task state to CLAIMED by a worker node."""
        self.status = TaskStatus.CLAIMED
        self.worker_id = worker_id
        self.updated_at = datetime.now(UTC)

    def mark_running(self) -> None:
        """Transition task state to actively executing."""
        self.status = TaskStatus.RUNNING
        self.updated_at = datetime.now(UTC)

    def mark_completed(self, result: dict[str, Any], duration_seconds: float = 0.0) -> None:
        """Mark task as successfully finished with result payload."""
        self.status = TaskStatus.COMPLETED
        self.result = result
        self.duration_seconds = duration_seconds
        self.completed_at = datetime.now(UTC)
        self.updated_at = datetime.now(UTC)

    def mark_failed(self, error: str, duration_seconds: float = 0.0) -> bool:
        """
        Record failure. Returns True if task can be retried, False if max retries exceeded.
        """
        self.duration_seconds = duration_seconds
        self.error_message = error
        self.updated_at = datetime.now(UTC)
        self.retry_count += 1
        if self.retry_count <= self.max_retries:
            self.status = TaskStatus.PENDING
            self.worker_id = None
            return True
        else:
            self.status = TaskStatus.FAILED
            self.completed_at = datetime.now(UTC)
            return False


class WorkerNode(BaseModel):
    """Heartbeat, identity, and capability registry of a worker node."""

    worker_id: str = Field(default_factory=lambda: f"worker-{uuid4().hex[:8]}")
    hostname: str = "localhost"
    ip: str = "127.0.0.1"
    pid: int = 0
    state: WorkerState = WorkerState.IDLE
    capabilities: list[TaskType] = Field(
        default_factory=lambda: [
            TaskType.FULL_SCAN,
            TaskType.PORT_SCAN,
            TaskType.WEB_AUDIT,
            TaskType.CRYPTO_AUDIT,
            TaskType.FUZZ_AUDIT,
            TaskType.SECRET_AUDIT,
            TaskType.CLOUD_AUDIT,
            TaskType.TEMPLATE_AUDIT,
            TaskType.DNS_AUDIT,
            TaskType.WAF_AUDIT,
            TaskType.CRAWL_AUDIT,
        ]
    )
    concurrency_limit: int = 2
    active_tasks: list[str] = Field(default_factory=list)
    completed_tasks_count: int = 0
    failed_tasks_count: int = 0
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_heartbeat: datetime = Field(default_factory=lambda: datetime.now(UTC))

    def update_heartbeat(self) -> None:
        """Refresh last heartbeat timestamp to prevent node dead-timeout."""
        self.last_heartbeat = datetime.now(UTC)

    def is_alive(self, timeout_seconds: float = 15.0) -> bool:
        """Check if node sent a heartbeat within the allowable threshold."""
        now = datetime.now(UTC)
        return (now - self.last_heartbeat).total_seconds() <= timeout_seconds


class ShardingMode(StrEnum):
    """Target distribution strategy across worker nodes."""

    ROUND_ROBIN = "round_robin"
    DOMAIN_GROUP = "domain_group"
    CAPABILITY_ROUTED = "capability_routed"


class DistributedJobConfig(BaseModel):
    """Configuration parameters for a multi-target, multi-agent scan campaign."""

    job_id: str = Field(default_factory=lambda: str(uuid4()))
    title: str = "Distributed Cluster Security Assessment"
    targets: list[str]
    task_types: list[TaskType] = Field(default_factory=lambda: [TaskType.FULL_SCAN])
    sharding_mode: ShardingMode = ShardingMode.ROUND_ROBIN
    max_retries: int = 3
    task_timeout_seconds: float = 120.0
    heartbeat_interval_seconds: float = 5.0
    heartbeat_timeout_seconds: float = 15.0
    broker_url: str = "memory://"
    profile_params: dict[str, Any] = Field(default_factory=dict)


class DistributedJobReport(BaseModel):
    """Comprehensive aggregated outcome of a distributed scanning campaign."""

    job_id: str
    title: str
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    duration_seconds: float = 0.0
    broker_type: str = "InMemory"
    total_tasks: int = 0
    completed_tasks: int = 0
    failed_tasks: int = 0
    cancelled_tasks: int = 0
    active_workers_count: int = 0
    participating_workers: list[WorkerNode] = Field(default_factory=list)
    aggregated_report: NetSpecterReport
    all_findings: list[WebFinding] = Field(default_factory=list)
    tasks: list[ScanTask] = Field(default_factory=list)

    @property
    def success_rate(self) -> float:
        """Percentage of tasks successfully completed."""
        if self.total_tasks == 0:
            return 100.0
        return round((self.completed_tasks / self.total_tasks) * 100, 2)

    @property
    def critical_findings_count(self) -> int:
        return sum(1 for f in self.all_findings if f.severity == RiskSeverity.CRITICAL)

    @property
    def high_findings_count(self) -> int:
        return sum(1 for f in self.all_findings if f.severity == RiskSeverity.HIGH)

    @property
    def medium_findings_count(self) -> int:
        return sum(1 for f in self.all_findings if f.severity == RiskSeverity.MEDIUM)

    @property
    def low_findings_count(self) -> int:
        return sum(1 for f in self.all_findings if f.severity == RiskSeverity.LOW)

    @property
    def info_findings_count(self) -> int:
        return sum(1 for f in self.all_findings if f.severity == RiskSeverity.INFO)
