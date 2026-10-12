"""
NetSpecter JSON Reporter.
Serializes scan reports to formatted JSON files.
"""

from __future__ import annotations

from pathlib import Path

from netspecter.core.models import NetSpecterReport


def generate_json_report(report: NetSpecterReport) -> str:
    """Serializes NetSpecter report to a JSON formatted string."""
    return report.model_dump_json(indent=2)


def export_json_report(report: NetSpecterReport, output_path: str | Path) -> str:
    """Exports NetSpecter report to a JSON file."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    json_str = generate_json_report(report)
    path.write_text(json_str, encoding="utf-8")
    return str(path.resolve())
