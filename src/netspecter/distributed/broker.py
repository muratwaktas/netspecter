"""
NetSpecter Distributed Task Brokers.
Provides abstract, in-memory, and Redis-backed task queuing, worker state
synchronization, and cluster heartbeat management.
"""

from __future__ import annotations

import asyncio
import logging
from abc import ABC, abstractmethod
from datetime import UTC, datetime
from typing import Any

from netspecter.distributed.models import (
    ScanTask,
    TaskStatus,
    TaskType,
    WorkerNode,
    WorkerState,
)

logger = logging.getLogger("netspecter.distributed.broker")


class BaseTaskBroker(ABC):
    """Abstract interface defining required task broker and cluster registry operations."""

    @abstractmethod
    async def connect(self) -> None:
        """Establish connection or initialize internal structures."""
        pass

    @abstractmethod
    async def disconnect(self) -> None:
        """Close connections and release resources."""
        pass

    @abstractmethod
    async def submit_task(self, task: ScanTask) -> None:
        """Enqueue an individual task into the broker."""
        pass

    @abstractmethod
    async def submit_tasks(self, tasks: list[ScanTask]) -> None:
        """Enqueue multiple tasks atomically or in batch."""
        pass

    @abstractmethod
    async def claim_task(
        self,
        worker_id: str,
        capabilities: list[TaskType] | None = None,
        timeout: float = 1.0,
    ) -> ScanTask | None:
        """Poll and atomically claim an eligible pending task matching worker capabilities."""
        pass

    @abstractmethod
    async def start_task(self, task_id: str, worker_id: str) -> None:
        """Mark a claimed task as RUNNING."""
        pass

    @abstractmethod
    async def complete_task(
        self,
        task_id: str,
        result: dict[str, Any],
        worker_id: str,
        duration_seconds: float = 0.0,
    ) -> None:
        """Record task completion with result payload."""
        pass

    @abstractmethod
    async def fail_task(
        self,
        task_id: str,
        error: str,
        worker_id: str,
        duration_seconds: float = 0.0,
    ) -> bool:
        """Record task failure; returns True if re-queued for retry, False if max retries reached."""
        pass

    @abstractmethod
    async def register_heartbeat(self, worker: WorkerNode) -> None:
        """Publish worker presence and state timestamp."""
        pass

    @abstractmethod
    async def get_active_workers(self, heartbeat_timeout: float = 15.0) -> list[WorkerNode]:
        """List all currently active worker nodes whose heartbeat is within timeout."""
        pass

    @abstractmethod
    async def get_task(self, task_id: str) -> ScanTask | None:
        """Retrieve current task state by ID."""
        pass

    @abstractmethod
    async def list_tasks(self, job_id: str | None = None) -> list[ScanTask]:
        """List all known tasks, optionally filtered by job ID."""
        pass

    @abstractmethod
    async def sweep_dead_workers(self, timeout_seconds: float = 15.0) -> list[str]:
        """Detect timed-out workers and recover their abandoned in-flight tasks."""
        pass

    @abstractmethod
    async def get_queue_size(self, task_type: TaskType | None = None) -> int:
        """Get the count of pending tasks in queue."""
        pass


class InMemoryTaskBroker(BaseTaskBroker):
    """
    High-performance, async-safe in-memory task broker.
    Provides zero-dependency multi-agent execution, local clustering,
    and instantaneous testing environments.
    """

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._tasks: dict[str, ScanTask] = {}
        self._workers: dict[str, WorkerNode] = {}
        self._connected: bool = False

    async def connect(self) -> None:
        self._connected = True

    async def disconnect(self) -> None:
        self._connected = False

    async def submit_task(self, task: ScanTask) -> None:
        async with self._lock:
            self._tasks[task.task_id] = task

    async def submit_tasks(self, tasks: list[ScanTask]) -> None:
        async with self._lock:
            for task in tasks:
                self._tasks[task.task_id] = task

    async def claim_task(
        self,
        worker_id: str,
        capabilities: list[TaskType] | None = None,
        timeout: float = 1.0,
    ) -> ScanTask | None:
        deadline = asyncio.get_running_loop().time() + timeout
        while True:
            async with self._lock:
                for task in self._tasks.values():
                    if task.status == TaskStatus.PENDING:
                        if capabilities is None or task.task_type in capabilities:
                            task.mark_claimed(worker_id)
                            # Update worker state
                            if worker_id in self._workers:
                                worker = self._workers[worker_id]
                                if task.task_id not in worker.active_tasks:
                                    worker.active_tasks.append(task.task_id)
                                worker.state = WorkerState.BUSY
                                worker.update_heartbeat()
                            return task

            if asyncio.get_running_loop().time() >= deadline:
                break
            await asyncio.sleep(0.05)

        return None

    async def start_task(self, task_id: str, worker_id: str) -> None:
        async with self._lock:
            task = self._tasks.get(task_id)
            if task:
                task.mark_running()
            if worker_id in self._workers:
                worker = self._workers[worker_id]
                worker.state = WorkerState.BUSY
                worker.update_heartbeat()

    async def complete_task(
        self,
        task_id: str,
        result: dict[str, Any],
        worker_id: str,
        duration_seconds: float = 0.0,
    ) -> None:
        async with self._lock:
            task = self._tasks.get(task_id)
            if task:
                task.mark_completed(result=result, duration_seconds=duration_seconds)

            if worker_id in self._workers:
                worker = self._workers[worker_id]
                worker.completed_tasks_count += 1
                if task_id in worker.active_tasks:
                    worker.active_tasks.remove(task_id)
                if not worker.active_tasks:
                    worker.state = WorkerState.IDLE
                worker.update_heartbeat()

    async def fail_task(
        self,
        task_id: str,
        error: str,
        worker_id: str,
        duration_seconds: float = 0.0,
    ) -> bool:
        async with self._lock:
            task = self._tasks.get(task_id)
            retried = False
            if task:
                retried = task.mark_failed(error=error, duration_seconds=duration_seconds)

            if worker_id in self._workers:
                worker = self._workers[worker_id]
                worker.failed_tasks_count += 1
                if task_id in worker.active_tasks:
                    worker.active_tasks.remove(task_id)
                if not worker.active_tasks:
                    worker.state = WorkerState.IDLE
                worker.update_heartbeat()

            return retried

    async def register_heartbeat(self, worker: WorkerNode) -> None:
        async with self._lock:
            worker.update_heartbeat()
            self._workers[worker.worker_id] = worker

    async def get_active_workers(self, heartbeat_timeout: float = 15.0) -> list[WorkerNode]:
        async with self._lock:
            return [
                w
                for w in self._workers.values()
                if w.is_alive(timeout_seconds=heartbeat_timeout) and w.state != WorkerState.OFFLINE
            ]

    async def get_task(self, task_id: str) -> ScanTask | None:
        async with self._lock:
            return self._tasks.get(task_id)

    async def list_tasks(self, job_id: str | None = None) -> list[ScanTask]:
        async with self._lock:
            if job_id is None:
                return list(self._tasks.values())
            return [t for t in self._tasks.values() if t.job_id == job_id]

    async def sweep_dead_workers(self, timeout_seconds: float = 15.0) -> list[str]:
        recovered_task_ids: list[str] = []
        async with self._lock:
            for worker in self._workers.values():
                if not worker.is_alive(timeout_seconds=timeout_seconds):
                    if worker.state != WorkerState.OFFLINE:
                        logger.warning(
                            f"Worker {worker.worker_id} timed out. Reclaiming active tasks..."
                        )
                        worker.state = WorkerState.OFFLINE
                        for task_id in list(worker.active_tasks):
                            task = self._tasks.get(task_id)
                            if task and not task.is_terminal:
                                task.mark_failed(
                                    f"Worker {worker.worker_id} heartbeat expired",
                                    duration_seconds=0.0,
                                )
                                recovered_task_ids.append(task_id)
                        worker.active_tasks.clear()
        return recovered_task_ids

    async def get_queue_size(self, task_type: TaskType | None = None) -> int:
        async with self._lock:
            if task_type is None:
                return sum(1 for t in self._tasks.values() if t.status == TaskStatus.PENDING)
            return sum(
                1
                for t in self._tasks.values()
                if t.status == TaskStatus.PENDING and t.task_type == task_type
            )


class RedisTaskBroker(BaseTaskBroker):
    """
    Production-grade distributed task broker using Redis backend.
    Enables horizontal scaling across multiple independent servers and worker nodes.
    """

    def __init__(self, redis_url: str = "redis://localhost:6379/0", prefix: str = "netspecter"):
        self.redis_url = redis_url
        self.prefix = prefix
        self._redis: Any = None

    async def connect(self) -> None:
        try:
            import redis.asyncio as aioredis

            self._redis = aioredis.from_url(
                self.redis_url,
                decode_responses=True,
                socket_connect_timeout=5.0,
            )
            # Test connectivity
            await self._redis.ping()
            logger.info(f"Connected to Redis broker at {self.redis_url}")
        except Exception as e:
            logger.warning(f"Failed to connect to Redis at {self.redis_url}: {e}")
            raise ConnectionError(f"RedisTaskBroker connection failed: {e}") from e

    async def disconnect(self) -> None:
        if self._redis:
            await self._redis.aclose()
            self._redis = None

    def _task_key(self, task_id: str) -> str:
        return f"{self.prefix}:tasks:{task_id}"

    def _queue_key(self, task_type: TaskType) -> str:
        return f"{self.prefix}:queue:{task_type.value}"

    def _job_tasks_key(self, job_id: str) -> str:
        return f"{self.prefix}:job:{job_id}:tasks"

    def _worker_key(self, worker_id: str) -> str:
        return f"{self.prefix}:workers:{worker_id}"

    def _heartbeat_zset_key(self) -> str:
        return f"{self.prefix}:heartbeats"

    async def submit_task(self, task: ScanTask) -> None:
        if not self._redis:
            raise RuntimeError("Redis broker is not connected")

        task_data = task.model_dump_json()
        pipeline = self._redis.pipeline()
        pipeline.set(self._task_key(task.task_id), task_data)
        pipeline.sadd(self._job_tasks_key(task.job_id), task.task_id)
        pipeline.lpush(self._queue_key(task.task_type), task.task_id)
        await pipeline.execute()

    async def submit_tasks(self, tasks: list[ScanTask]) -> None:
        if not self._redis:
            raise RuntimeError("Redis broker is not connected")

        pipeline = self._redis.pipeline()
        for task in tasks:
            pipeline.set(self._task_key(task.task_id), task.model_dump_json())
            pipeline.sadd(self._job_tasks_key(task.job_id), task.task_id)
            pipeline.lpush(self._queue_key(task.task_type), task.task_id)
        await pipeline.execute()

    async def claim_task(
        self,
        worker_id: str,
        capabilities: list[TaskType] | None = None,
        timeout: float = 1.0,
    ) -> ScanTask | None:
        if not self._redis:
            raise RuntimeError("Redis broker is not connected")

        eligible_types = capabilities or list(TaskType)
        queue_keys = [self._queue_key(t) for t in eligible_types]

        deadline = asyncio.get_running_loop().time() + timeout
        while True:
            # Poll each eligible queue
            for q_key in queue_keys:
                task_id = await self._redis.rpop(q_key)
                if task_id:
                    # Fetch task
                    raw = await self._redis.get(self._task_key(task_id))
                    if raw:
                        task = ScanTask.model_validate_json(raw)
                        if task.status == TaskStatus.PENDING:
                            task.mark_claimed(worker_id)
                            await self._redis.set(self._task_key(task_id), task.model_dump_json())

                            # Update worker active tasks
                            worker_raw = await self._redis.get(self._worker_key(worker_id))
                            if worker_raw:
                                worker = WorkerNode.model_validate_json(worker_raw)
                                if task_id not in worker.active_tasks:
                                    worker.active_tasks.append(task_id)
                                worker.state = WorkerState.BUSY
                                await self.register_heartbeat(worker)
                            return task

            if asyncio.get_running_loop().time() >= deadline:
                break
            await asyncio.sleep(0.05)

        return None

    async def start_task(self, task_id: str, worker_id: str) -> None:
        if not self._redis:
            raise RuntimeError("Redis broker is not connected")

        raw = await self._redis.get(self._task_key(task_id))
        if raw:
            task = ScanTask.model_validate_json(raw)
            task.mark_running()
            await self._redis.set(self._task_key(task_id), task.model_dump_json())

    async def complete_task(
        self,
        task_id: str,
        result: dict[str, Any],
        worker_id: str,
        duration_seconds: float = 0.0,
    ) -> None:
        if not self._redis:
            raise RuntimeError("Redis broker is not connected")

        raw = await self._redis.get(self._task_key(task_id))
        if raw:
            task = ScanTask.model_validate_json(raw)
            task.mark_completed(result=result, duration_seconds=duration_seconds)
            await self._redis.set(self._task_key(task_id), task.model_dump_json())

        # Update worker
        worker_raw = await self._redis.get(self._worker_key(worker_id))
        if worker_raw:
            worker = WorkerNode.model_validate_json(worker_raw)
            worker.completed_tasks_count += 1
            if task_id in worker.active_tasks:
                worker.active_tasks.remove(task_id)
            if not worker.active_tasks:
                worker.state = WorkerState.IDLE
            await self.register_heartbeat(worker)

    async def fail_task(
        self,
        task_id: str,
        error: str,
        worker_id: str,
        duration_seconds: float = 0.0,
    ) -> bool:
        if not self._redis:
            raise RuntimeError("Redis broker is not connected")

        raw = await self._redis.get(self._task_key(task_id))
        retried = False
        if raw:
            task = ScanTask.model_validate_json(raw)
            retried = task.mark_failed(error=error, duration_seconds=duration_seconds)
            await self._redis.set(self._task_key(task_id), task.model_dump_json())
            if retried:
                # Re-queue task into pending list
                await self._redis.lpush(self._queue_key(task.task_type), task_id)

        # Update worker
        worker_raw = await self._redis.get(self._worker_key(worker_id))
        if worker_raw:
            worker = WorkerNode.model_validate_json(worker_raw)
            worker.failed_tasks_count += 1
            if task_id in worker.active_tasks:
                worker.active_tasks.remove(task_id)
            if not worker.active_tasks:
                worker.state = WorkerState.IDLE
            await self.register_heartbeat(worker)

        return retried

    async def register_heartbeat(self, worker: WorkerNode) -> None:
        if not self._redis:
            raise RuntimeError("Redis broker is not connected")

        worker.update_heartbeat()
        now_ts = datetime.now(UTC).timestamp()
        pipeline = self._redis.pipeline()
        pipeline.set(self._worker_key(worker.worker_id), worker.model_dump_json())
        pipeline.zadd(self._heartbeat_zset_key(), {worker.worker_id: now_ts})
        await pipeline.execute()

    async def get_active_workers(self, heartbeat_timeout: float = 15.0) -> list[WorkerNode]:
        if not self._redis:
            raise RuntimeError("Redis broker is not connected")

        min_score = datetime.now(UTC).timestamp() - heartbeat_timeout
        worker_ids = await self._redis.zrangebyscore(self._heartbeat_zset_key(), min_score, "+inf")
        workers: list[WorkerNode] = []
        if worker_ids:
            raw_workers = await self._redis.mget([self._worker_key(w_id) for w_id in worker_ids])
            for raw in raw_workers:
                if raw:
                    node = WorkerNode.model_validate_json(raw)
                    if node.state != WorkerState.OFFLINE:
                        workers.append(node)
        return workers

    async def get_task(self, task_id: str) -> ScanTask | None:
        if not self._redis:
            raise RuntimeError("Redis broker is not connected")

        raw = await self._redis.get(self._task_key(task_id))
        if raw:
            return ScanTask.model_validate_json(raw)
        return None

    async def list_tasks(self, job_id: str | None = None) -> list[ScanTask]:
        if not self._redis:
            raise RuntimeError("Redis broker is not connected")

        if job_id:
            task_ids = await self._redis.smembers(self._job_tasks_key(job_id))
        else:
            pattern = f"{self.prefix}:tasks:*"
            keys = await self._redis.keys(pattern)
            task_ids = [k.split(":")[-1] for k in keys]

        if not task_ids:
            return []

        raw_tasks = await self._redis.mget([self._task_key(tid) for tid in task_ids])
        tasks: list[ScanTask] = []
        for raw in raw_tasks:
            if raw:
                tasks.append(ScanTask.model_validate_json(raw))
        return tasks

    async def sweep_dead_workers(self, timeout_seconds: float = 15.0) -> list[str]:
        if not self._redis:
            raise RuntimeError("Redis broker is not connected")

        cutoff = datetime.now(UTC).timestamp() - timeout_seconds
        dead_worker_ids = await self._redis.zrangebyscore(
            self._heartbeat_zset_key(), "-inf", cutoff
        )
        recovered: list[str] = []

        for w_id in dead_worker_ids:
            raw = await self._redis.get(self._worker_key(w_id))
            if raw:
                worker = WorkerNode.model_validate_json(raw)
                if worker.state != WorkerState.OFFLINE:
                    worker.state = WorkerState.OFFLINE
                    for task_id in worker.active_tasks:
                        task_raw = await self._redis.get(self._task_key(task_id))
                        if task_raw:
                            task = ScanTask.model_validate_json(task_raw)
                            if not task.is_terminal:
                                retried = task.mark_failed(
                                    f"Worker {w_id} heartbeat expired", duration_seconds=0.0
                                )
                                await self._redis.set(
                                    self._task_key(task_id), task.model_dump_json()
                                )
                                if retried:
                                    await self._redis.lpush(
                                        self._queue_key(task.task_type), task_id
                                    )
                                recovered.append(task_id)
                    worker.active_tasks.clear()
                    await self._redis.set(self._worker_key(w_id), worker.model_dump_json())
                    await self._redis.zrem(self._heartbeat_zset_key(), w_id)

        return recovered

    async def get_queue_size(self, task_type: TaskType | None = None) -> int:
        if not self._redis:
            raise RuntimeError("Redis broker is not connected")

        if task_type:
            return int(await self._redis.llen(self._queue_key(task_type)))
        total = 0
        for t in TaskType:
            total += int(await self._redis.llen(self._queue_key(t)))
        return total


def create_broker(broker_url: str | None = None) -> BaseTaskBroker:
    """
    Factory function for task brokers.
    Accepts redis:// / rediss:// URLs, or defaults to in-memory broker.
    """
    if broker_url and (broker_url.startswith("redis://") or broker_url.startswith("rediss://")):
        return RedisTaskBroker(redis_url=broker_url)
    return InMemoryTaskBroker()
