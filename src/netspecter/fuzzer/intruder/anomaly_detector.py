"""
NetSpecter Intruder Anomaly & Side-Channel Detector.
Performs baseline statistical profiling, response differential analysis,
error pattern fingerprinting, and timing side-channel anomaly detection.
"""

from __future__ import annotations

import re
import statistics
from dataclasses import dataclass, field

from netspecter.fuzzer.intruder.models import GrepMatchRule, GrepRule, IntruderResult

# Common database and application error signatures indicating injection
OFFENSIVE_SIGNATURES = [
    (r"SQL syntax.*MySQL", "MySQL Error"),
    (r"Warning.*mysql_", "MySQL PHP Driver Error"),
    (r"valid PostgreSQL result", "PostgreSQL Error"),
    (r"PostgreSQL.*ERROR", "PostgreSQL Error"),
    (r"Driver.*SQL[-_ ]*Server", "MSSQL Error"),
    (r"OLE DB.*SQL Server", "MSSQL OLE Error"),
    (r"ORA-[0-9]{4,5}", "Oracle DB Error"),
    (r"SQLite/JDBCDriver", "SQLite Error"),
    (r"System\.Data\.SqlClient\.", ".NET SQL Exception"),
    (r"org\.hibernate\.exception", "Hibernate Java Exception"),
    (r"root:.*:0:0:", "/etc/passwd Leak"),
    (r"\[boot loader\]", "boot.ini Leak"),
    (r"ami-id|instance-id|instance-type", "AWS Metadata IMDS Leak"),
]


@dataclass
class BaselineProfile:
    """Statistical model of normal target responses."""

    status_codes: list[int] = field(default_factory=list)
    lengths: list[int] = field(default_factory=list)
    word_counts: list[int] = field(default_factory=list)
    round_trip_times: list[float] = field(default_factory=list)

    @property
    def primary_status(self) -> int:
        return (
            max(set(self.status_codes), key=self.status_codes.count) if self.status_codes else 200
        )

    @property
    def avg_length(self) -> float:
        return statistics.mean(self.lengths) if self.lengths else 0.0

    @property
    def avg_words(self) -> float:
        return statistics.mean(self.word_counts) if self.word_counts else 0.0

    @property
    def avg_time_ms(self) -> float:
        return statistics.mean(self.round_trip_times) if self.round_trip_times else 0.0

    @property
    def time_std_ms(self) -> float:
        return statistics.stdev(self.round_trip_times) if len(self.round_trip_times) > 1 else 50.0


class AnomalyDetector:
    """Analyzes intruder responses against baseline profiles to flag exploitable differences."""

    def __init__(self, baseline: BaselineProfile | None = None) -> None:
        self.baseline = baseline or BaselineProfile()
        self._compiled_error_regexes = [
            (re.compile(pattern, re.IGNORECASE), label) for pattern, label in OFFENSIVE_SIGNATURES
        ]

    def record_baseline_sample(
        self,
        status_code: int,
        response_length: int,
        word_count: int,
        round_trip_ms: float,
    ) -> None:
        """Incorporates a baseline calibration sample into the statistical profile."""
        self.baseline.status_codes.append(status_code)
        self.baseline.lengths.append(response_length)
        self.baseline.word_counts.append(word_count)
        self.baseline.round_trip_times.append(round_trip_ms)

    def analyze_response(
        self,
        result: IntruderResult,
        response_text: str,
        extract_rules: list[GrepRule],
        match_rules: list[GrepMatchRule],
    ) -> IntruderResult:
        """
        Calculates differential anomalies, side-channel delays, and pattern extractions.
        Updates result in-place and returns it.
        """
        score = 0.0
        reasons: list[str] = []

        # 1. Regex Token Extractions
        for rule in extract_rules:
            try:
                m = re.search(rule.regex, response_text)
                if m:
                    extracted = (
                        m.group(rule.group_index)
                        if len(m.groups()) >= rule.group_index
                        else m.group(0)
                    )
                    result.extracted_tokens[rule.name] = extracted[:100]
            except Exception:
                pass

        # 2. Grep Match Rules
        for m_rule in match_rules:
            found = m_rule.pattern in response_text
            is_match = (not found) if m_rule.invert else found
            if is_match:
                result.matched_flags.append(m_rule.name)
                score += 0.3
                reasons.append(f"Match: {m_rule.name}")

        # 3. Known Vulnerability & Error Signatures
        for reg, label in self._compiled_error_regexes:
            if reg.search(response_text):
                result.matched_flags.append(label)
                score += 0.8
                reasons.append(f"Vuln Signature: {label}")
                break

        # 4. Status Code Differential
        base_status = self.baseline.primary_status
        if result.status_code != base_status:
            if result.status_code == 200 and base_status in (404, 403, 401, 500):
                score += 0.7
                reasons.append(f"Status Shift: {base_status} ➔ 200 OK")
            elif result.status_code == 302 or result.status_code == 301:
                score += 0.5
                reasons.append(f"Redirect Triggered ({result.status_code})")
            elif result.status_code == 500 and base_status != 500:
                score += 0.6
                reasons.append("Internal Server Error (500)")
            elif result.status_code in (401, 403) and base_status == 404:
                score += 0.4
                reasons.append(f"Protected Resource Identified ({result.status_code})")

        # 5. Response Length Differential
        base_len = self.baseline.avg_length
        if base_len > 0:
            len_delta = abs(result.response_length - base_len)
            pct_delta = len_delta / base_len
            if pct_delta > 0.20 and len_delta > 50:
                score += min(0.6, pct_delta * 0.5)
                reasons.append(
                    f"Length Delta ({result.response_length - base_len:+d}B, {int(pct_delta * 100)}%)"
                )

        # 6. Timing Side-Channel Detection (Blind SQLi / Command Injection sleeps)
        base_time = self.baseline.avg_time_ms
        if result.round_trip_ms > (base_time + 4000.0) or (
            result.round_trip_ms > 4500.0 and base_time < 1500.0
        ):
            score += 0.9
            reasons.append(
                f"Timing Outlier: {int(result.round_trip_ms)}ms (Baseline: {int(base_time)}ms)"
            )

        # 7. Final Score Evaluation
        result.anomaly_score = round(min(1.0, score), 2)
        result.is_anomaly = result.anomaly_score >= 0.5 or bool(result.matched_flags)
        result.anomaly_reasons = reasons

        return result
