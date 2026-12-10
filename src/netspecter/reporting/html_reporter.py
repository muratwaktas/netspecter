"""
NetSpecter HTML Reporter.
Renders interactive, standalone cyber-themed HTML audit reports using Jinja2.
"""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from netspecter.core.models import NetSpecterReport

TEMPLATES_DIR = Path(__file__).parent / "templates"


def render_html_report(report: NetSpecterReport) -> str:
    """Renders the HTML report template directly to a string."""
    from netspecter.core.i18n import (
        get_language,
        is_turkish,
        t,
        translate_category,
        translate_finding_title,
        translate_remediation,
        translate_severity,
    )

    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    env.globals["t"] = t
    env.globals["translate_category"] = translate_category
    env.globals["translate_finding_title"] = translate_finding_title
    env.globals["translate_remediation"] = translate_remediation
    env.globals["translate_severity"] = translate_severity
    env.globals["is_turkish"] = is_turkish
    env.globals["lang"] = get_language()
    template = env.get_template("report.html.j2")
    return template.render(report=report)


generate_html_report = render_html_report


def export_html_report(report: NetSpecterReport, output_path: str | Path) -> str:
    """Renders the HTML report template and writes it to disk."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    html_content = render_html_report(report)
    path.write_text(html_content, encoding="utf-8")
    return str(path.resolve())
