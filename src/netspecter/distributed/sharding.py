"""
NetSpecter Target Sharding & Task Partitioner.
Partitions large target spaces, CIDR blocks, and multi-domain attack surfaces
into discrete, balanced work units for distributed worker clusters.
"""

from __future__ import annotations

from urllib.parse import urlparse
from uuid import uuid4

from netspecter.distributed.models import (
    DistributedJobConfig,
    ScanTask,
    ShardingMode,
    TaskType,
)


def extract_base_target(target: str) -> str:
    """Normalize target string to hostname or domain for grouping."""
    cleaned = target.strip()
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        return parsed.hostname or cleaned
    return cleaned.split(":")[0].split("/")[0]


SECOND_LEVEL_TLDS = frozenset({"co", "com", "org", "net", "edu", "gov", "ac", "mil"})


def group_targets_by_domain(targets: list[str]) -> dict[str, list[str]]:
    """Group subdomains and endpoints by root or parent domain."""
    groups: dict[str, list[str]] = {}
    for target in targets:
        host = extract_base_target(target)
        parts = host.split(".")
        if len(parts) >= 3 and parts[-2].lower() in SECOND_LEVEL_TLDS and not parts[-1].isdigit():
            domain_key = ".".join(parts[-3:])
        elif len(parts) >= 2 and not parts[-1].isdigit():
            # Domain key like example.com
            domain_key = ".".join(parts[-2:])
        else:
            domain_key = host

        if domain_key not in groups:
            groups[domain_key] = []
        groups[domain_key].append(target)
    return groups


class TargetPartitioner:
    """Creates ScanTask instances from targets based on configured sharding strategy."""

    def __init__(self, config: DistributedJobConfig) -> None:
        self.config = config

    def generate_tasks(self) -> list[ScanTask]:
        """
        Generate list of distributed ScanTask items according to configuration and sharding mode.
        """
        tasks: list[ScanTask] = []
        job_id = self.config.job_id
        task_types = self.config.task_types or [TaskType.FULL_SCAN]
        max_retries = self.config.max_retries
        profile_params = self.config.profile_params

        if self.config.sharding_mode == ShardingMode.DOMAIN_GROUP:
            # Group targets by domain to distribute domain workloads
            groups = group_targets_by_domain(self.config.targets)
            for domain_key, target_list in groups.items():
                for target in target_list:
                    for t_type in task_types:
                        tasks.append(
                            ScanTask(
                                task_id=str(uuid4()),
                                job_id=job_id,
                                task_type=t_type,
                                target=target,
                                max_retries=max_retries,
                                params={
                                    **profile_params,
                                    "domain_group": domain_key,
                                },
                            )
                        )
        else:
            # Round-robin or capability routed: atomic task per target and task type
            for target in self.config.targets:
                for t_type in task_types:
                    tasks.append(
                        ScanTask(
                            task_id=str(uuid4()),
                            job_id=job_id,
                            task_type=t_type,
                            target=target,
                            max_retries=max_retries,
                            params=dict(profile_params),
                        )
                    )

        return tasks
