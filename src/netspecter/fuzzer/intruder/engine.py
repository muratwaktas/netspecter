"""
NetSpecter Intruder Fuzzing & Anomaly Execution Engine.
High-throughput asynchronous engine orchestrating Turbo Intruder-grade HTTP fuzzing,
rate limiting, proxy rotation, baseline calibration, and real-time anomaly discovery.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
import random
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import httpx

from netspecter.fuzzer.intruder.anomaly_detector import AnomalyDetector
from netspecter.fuzzer.intruder.models import (
    IntruderConfig,
    IntruderJobStatus,
    IntruderJobSummary,
    IntruderResult,
)
from netspecter.fuzzer.intruder.payload_engine import PayloadEngine
from netspecter.fuzzer.intruder.template_parser import TemplateParser

logger = logging.getLogger("netspecter.fuzzer.intruder")


class IntruderEngine:
    """High-throughput asynchronous web intruder and fuzzing engine."""

    def __init__(self, config: IntruderConfig) -> None:
        self.config = config
        self.parsed_template = TemplateParser.parse(
            raw_text=config.template_raw,
            target_base_url=config.target_url,
            delimiter=config.marker_delimiter,
        )
        self.anomaly_detector = AnomalyDetector()
        self.results: list[IntruderResult] = []
        self.summary = IntruderJobSummary(
            target=self.parsed_template.url,
            attack_mode=config.attack_mode,
        )
        self._is_stopped = False
        self._is_paused = False

    def stop(self) -> None:
        """Terminates active intruder fuzzing session."""
        self._is_stopped = True
        self.summary.status = IntruderJobStatus.CANCELLED

    def pause(self) -> None:
        self._is_paused = True
        self.summary.status = IntruderJobStatus.PAUSED

    def resume(self) -> None:
        self._is_paused = False
        self.summary.status = IntruderJobStatus.RUNNING

    async def calibrate_baseline(self, client: httpx.AsyncClient) -> None:
        """Sends initial calibration requests to compute normal server responses."""
        baseline_values = self.parsed_template.baseline_payloads
        method, url, headers, body = TemplateParser.substitute(
            self.parsed_template,
            baseline_values,
            delimiter=self.config.marker_delimiter,
        )

        for _ in range(max(1, self.config.baseline_request_count)):
            try:
                t0 = time.perf_counter()
                resp = await client.request(
                    method=method,
                    url=url,
                    headers=headers,
                    content=body.encode("utf-8") if body else None,
                    timeout=self.config.timeout_sec,
                    follow_redirects=self.config.follow_redirects,
                )
                rtt_ms = (time.perf_counter() - t0) * 1000.0
                text = resp.text
                wc = len(text.split())
                self.anomaly_detector.record_baseline_sample(
                    status_code=resp.status_code,
                    response_length=len(resp.content),
                    word_count=wc,
                    round_trip_ms=rtt_ms,
                )
            except Exception as exc:
                logger.debug(f"Baseline calibration request failed: {exc}")

        self.summary.baseline_status = self.anomaly_detector.baseline.primary_status
        self.summary.baseline_length = int(self.anomaly_detector.baseline.avg_length)
        self.summary.baseline_time_ms = round(self.anomaly_detector.baseline.avg_time_ms, 1)

    async def run(
        self,
        on_result: Callable[[IntruderResult, float], Any] | None = None,
    ) -> list[IntruderResult]:
        """
        Executes the configured intruder attack against target endpoints.
        Optionally streams real-time results via on_result(result, progress_pct).
        """
        self.summary.status = IntruderJobStatus.RUNNING
        self.summary.started_at = datetime.now(UTC)

        # 1. Generate full attack vector stream
        attack_stream = list(
            PayloadEngine.orchestrate_attack_stream(
                attack_mode=self.config.attack_mode,
                payload_sets=self.config.payload_sets,
                marker_count=len(self.parsed_template.markers),
                baseline_payloads=self.parsed_template.baseline_payloads,
            )
        )
        self.summary.total_payloads = len(attack_stream)

        # Setup HTTP Client
        transport_args: dict[str, Any] = {"verify": False}
        if self.config.proxy_url:
            transport_args["proxy"] = self.config.proxy_url

        timeout = httpx.Timeout(self.config.timeout_sec)
        limits = httpx.Limits(
            max_connections=self.config.concurrency * 2,
            max_keepalive_connections=self.config.concurrency,
        )

        semaphore = asyncio.Semaphore(max(1, self.config.concurrency))
        req_interval = 1.0 / self.config.rate_limit_rps if self.config.rate_limit_rps > 0 else 0.0

        async with httpx.AsyncClient(timeout=timeout, limits=limits, **transport_args) as client:
            # 2. Baseline Profiling
            await self.calibrate_baseline(client)

            # 3. Dispatched Task Execution
            completed_count = 0
            t_start = time.perf_counter()

            async def _execute_single(
                req_id: int, pos_idx: int, payloads: list[str]
            ) -> IntruderResult:
                nonlocal completed_count
                while self._is_paused and not self._is_stopped:
                    await asyncio.sleep(0.2)

                if self._is_stopped:
                    return IntruderResult(
                        request_id=req_id, payload_values=payloads, error="Stopped"
                    )

                async with semaphore:
                    if self.config.jitter_ms > 0:
                        await asyncio.sleep(random.uniform(0, self.config.jitter_ms / 1000.0))
                    elif req_interval > 0:
                        await asyncio.sleep(req_interval)

                    method, url, headers, body = TemplateParser.substitute(
                        self.parsed_template,
                        payloads,
                        delimiter=self.config.marker_delimiter,
                    )

                    result = IntruderResult(
                        request_id=req_id,
                        payload_values=payloads,
                        position_index=pos_idx,
                    )

                    t0 = time.perf_counter()
                    try:
                        resp = await client.request(
                            method=method,
                            url=url,
                            headers=headers,
                            content=body.encode("utf-8") if body else None,
                            follow_redirects=self.config.follow_redirects,
                        )
                        rtt_ms = (time.perf_counter() - t0) * 1000.0
                        resp_text = resp.text

                        result.status_code = resp.status_code
                        result.response_length = len(resp.content)
                        result.word_count = len(resp_text.split())
                        result.line_count = len(resp_text.splitlines())
                        result.round_trip_ms = rtt_ms

                        # Anomaly and pattern evaluation
                        self.anomaly_detector.analyze_response(
                            result=result,
                            response_text=resp_text,
                            extract_rules=self.config.grep_extract_rules,
                            match_rules=self.config.grep_match_rules,
                        )

                        if result.is_anomaly:
                            self.summary.anomalies_count += 1

                    except Exception as exc:
                        result.error = str(exc)
                        self.summary.error_count += 1

                    completed_count += 1
                    self.summary.completed_requests = completed_count

                    elapsed = max(0.001, time.perf_counter() - t_start)
                    self.summary.requests_per_second = round(completed_count / elapsed, 1)

                    pct = (completed_count / max(1, self.summary.total_payloads)) * 100.0
                    if on_result:
                        try:
                            if asyncio.iscoroutinefunction(on_result):
                                await on_result(result, pct)
                            else:
                                on_result(result, pct)
                        except Exception:
                            pass

                    return result

            # Run all attack combinations
            tasks = [
                _execute_single(req_id=idx + 1, pos_idx=pos, payloads=vector)
                for idx, (pos, vector) in enumerate(attack_stream)
            ]

            results = await asyncio.gather(*tasks)
            self.results = results

        self.summary.completed_at = datetime.now(UTC)
        if self.summary.status != IntruderJobStatus.CANCELLED:
            self.summary.status = IntruderJobStatus.COMPLETED

        return self.results

    def export_csv(self) -> str:
        """Serializes attack results to standard CSV format."""
        output = io.StringIO()
        fieldnames = [
            "Request",
            "Payloads",
            "Status",
            "Length",
            "Words",
            "Lines",
            "Time_ms",
            "Anomaly",
            "Reasons",
            "Extracted_Tokens",
            "Error",
        ]
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()

        for r in self.results:
            writer.writerow(
                {
                    "Request": r.request_id,
                    "Payloads": " | ".join(r.payload_values),
                    "Status": r.status_code,
                    "Length": r.response_length,
                    "Words": r.word_count,
                    "Lines": r.line_count,
                    "Time_ms": round(r.round_trip_ms, 1),
                    "Anomaly": "YES" if r.is_anomaly else "NO",
                    "Reasons": "; ".join(r.anomaly_reasons),
                    "Extracted_Tokens": json.dumps(r.extracted_tokens),
                    "Error": r.error or "",
                }
            )

        return output.getvalue()

    def export_json(self) -> str:
        """Serializes attack session and results to JSON."""
        return json.dumps(
            {
                "summary": self.summary.model_dump(mode="json"),
                "results": [r.model_dump(mode="json") for r in self.results],
            },
            indent=2,
        )
