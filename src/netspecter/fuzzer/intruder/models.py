"""
NetSpecter Advanced Web Intruder & Fuzzing Workbench Models.
Defines typed schemas for attack modes (Sniper, Battering Ram, Pitchfork, Cluster Bomb),
payload generators, transformation pipelines, template position markers, and response anomalies.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class IntruderAttackMode(StrEnum):
    """
    Intruder attack orchestration modes inspired by Burp Suite Intruder & Turbo Intruder.
    """

    SNIPER = "sniper"  # 1 payload set, iterates position by position
    BATTERING_RAM = (
        "battering_ram"  # 1 payload set, inserts same payload into all positions simultaneously
    )
    PITCHFORK = "pitchfork"  # N payload sets, steps through all lists in lockstep (row-by-row)
    CLUSTER_BOMB = (
        "cluster_bomb"  # N payload sets, permutations across all sets (Cartesian product)
    )


class PayloadType(StrEnum):
    """Supported payload source generators."""

    WORDLIST = "wordlist"
    NUMBERS = "numbers"
    DATES = "dates"
    CHARSET_BRUTEFORCE = "charset"
    CUSTOM_LIST = "custom_list"


class PayloadProcessorType(StrEnum):
    """Payload transformation pipeline processors."""

    URL_ENCODE = "url_encode"
    DOUBLE_URL_ENCODE = "double_url_encode"
    BASE64_ENCODE = "base64_encode"
    BASE64_DECODE = "base64_decode"
    HEX_ENCODE = "hex_encode"
    MD5_HASH = "md5_hash"
    SHA256_HASH = "sha256_hash"
    UPPERCASE = "uppercase"
    LOWERCASE = "lowercase"
    NULL_BYTE_SUFFIX = "null_byte_suffix"
    PREFIX_SUFFIX = "prefix_suffix"


class PayloadProcessorConfig(BaseModel):
    """Configuration for an individual payload transformation step."""

    processor_type: PayloadProcessorType
    prefix: str = ""
    suffix: str = ""


class PayloadSetConfig(BaseModel):
    """Configuration for an individual payload set."""

    set_id: int = 1
    payload_type: PayloadType = PayloadType.CUSTOM_LIST
    items: list[str] = Field(default_factory=list)
    wordlist_path: str | None = None
    # Number range options
    range_min: int = 0
    range_max: int = 100
    range_step: int = 1
    range_pad_digits: int = 0  # e.g., 4 -> 0001, 0002
    range_base: str = "decimal"  # decimal or hex
    # Date options
    date_start: str = "2026-01-01"
    date_end: str = "2026-12-31"
    date_format: str = "%Y-%m-%d"
    date_step_days: int = 1
    # Charset bruteforce options
    charset: str = "abcdefghijklmnopqrstuvwxyz0123456789"
    min_length: int = 1
    max_length: int = 3
    # Transformation pipelines
    processors: list[PayloadProcessorConfig] = Field(default_factory=list)


class GrepRule(BaseModel):
    """Regex rule for extracting tokens or reflection evidence from response bodies."""

    name: str
    regex: str
    group_index: int = 1


class GrepMatchRule(BaseModel):
    """Rule for checking presence or absence of specific strings or status codes."""

    name: str
    pattern: str
    invert: bool = False  # True means flag when NOT found


class RequestPositionMarker(BaseModel):
    """Location marker of an injection target inside a raw request template."""

    position_index: int
    offset_start: int
    offset_end: int
    original_value: str
    target_part: str = "body"  # "url", "header", or "body"


class ParsedTemplateRequest(BaseModel):
    """Structured representation of a parsed HTTP request template with injection markers."""

    method: str = "GET"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    raw_template: str
    markers: list[RequestPositionMarker] = Field(default_factory=list)
    baseline_payloads: list[str] = Field(default_factory=list)


class IntruderConfig(BaseModel):
    """Execution configuration for an Intruder fuzzing session."""

    attack_mode: IntruderAttackMode = IntruderAttackMode.SNIPER
    template_raw: str
    target_url: str = ""
    payload_sets: list[PayloadSetConfig] = Field(default_factory=list)
    marker_delimiter: str = "§"  # default Burp delimiter §payload§
    concurrency: int = 10
    rate_limit_rps: float = 0.0  # 0.0 = unlimited
    jitter_ms: int = 0
    timeout_sec: float = 10.0
    follow_redirects: bool = False
    proxy_url: str | None = None
    grep_extract_rules: list[GrepRule] = Field(default_factory=list)
    grep_match_rules: list[GrepMatchRule] = Field(default_factory=list)
    baseline_request_count: int = 2
    auto_detect_anomalies: bool = True
    stop_on_waf_rate_limit: bool = True


class IntruderResult(BaseModel):
    """Metrics and diagnostic output of a single executed intruder request."""

    request_id: int
    payload_values: list[str] = Field(default_factory=list)
    position_index: int = 0
    status_code: int = 0
    response_length: int = 0
    word_count: int = 0
    line_count: int = 0
    round_trip_ms: float = 0.0
    error: str | None = None
    extracted_tokens: dict[str, str] = Field(default_factory=dict)
    matched_flags: list[str] = Field(default_factory=list)
    anomaly_score: float = 0.0  # 0.0 to 1.0
    is_anomaly: bool = False
    anomaly_reasons: list[str] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))

    def to_summary_row(self) -> dict[str, Any]:
        return {
            "req": self.request_id,
            "payloads": " | ".join(self.payload_values),
            "status": self.status_code,
            "length": self.response_length,
            "words": self.word_count,
            "time_ms": round(self.round_trip_ms, 1),
            "anomaly": "★" if self.is_anomaly else "",
            "notes": ", ".join(self.anomaly_reasons),
        }


class IntruderJobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


class IntruderJobSummary(BaseModel):
    """High-level summary of an active or completed intruder fuzzing job."""

    job_id: str = Field(default_factory=lambda: str(uuid4()))
    target: str = ""
    attack_mode: IntruderAttackMode = IntruderAttackMode.SNIPER
    status: IntruderJobStatus = IntruderJobStatus.QUEUED
    total_payloads: int = 0
    completed_requests: int = 0
    error_count: int = 0
    anomalies_count: int = 0
    requests_per_second: float = 0.0
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    baseline_status: int = 200
    baseline_length: int = 0
    baseline_time_ms: float = 0.0
