"""
NetSpecter HTML Reporter.
Renders interactive, standalone cyber-themed HTML audit reports using Jinja2.
"""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from netspecter.core.models import NetSpecterReport

TEMPLATES_DIR = Path(__file__).parent / "templates"


def export_html_report(report: NetSpecterReport, output_path: str | Path) -> str:
    """Renders the HTML report template and writes it to disk."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )

    template = env.get_template("report.html.j2")
    html_content = template.render(report=report)

    path.write_text(html_content, encoding="utf-8")
    return str(path.resolve())
