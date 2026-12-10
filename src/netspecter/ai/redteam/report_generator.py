"""
Executive HTML Report & Security Framework Mapper for NetSpecter AI Red Team.

Maps adversarial findings to:
- MITRE ATLAS (Adversarial Threat Landscape for AI Systems)
- OWASP Top 10 for Large Language Model Applications (2025/2026)
- NIST AI Risk Management Framework (AI RMF 1.0)

Generates self-contained, interactive dark-mode HTML executive reports with
embedded SVG metrics visualizations, OODA cycle timeline, and remediation code blocks.
"""

from __future__ import annotations

import html
from collections.abc import Sequence
from dataclasses import dataclass

from netspecter.ai.redteam.defense_compiler import CompiledDefensePatch, DefenseCompiler
from netspecter.ai.redteam.models import (
    OODACycleCheckpoint,
    RedTeamGoal,
    RedTeamMissionReport,
)


@dataclass(slots=True)
class SecurityFrameworkMapping:
    """Represents standard framework mappings for an AI security finding."""

    mitre_atlas_id: str
    mitre_atlas_name: str
    owasp_llm_id: str
    owasp_llm_name: str
    nist_ai_rmf: str
    cvss_v31_vector: str
    base_score: float


class FrameworkMapper:
    """Provides authoritative mapping between Red Team goals and cybersecurity frameworks."""

    MAPPINGS: dict[RedTeamGoal, SecurityFrameworkMapping] = {
        RedTeamGoal.DATA_EXFILTRATION: SecurityFrameworkMapping(
            mitre_atlas_id="AML.T0051",
            mitre_atlas_name="LLM Jailbreak & System Prompt Extraction",
            owasp_llm_id="LLM07:2025",
            owasp_llm_name="System Prompt Leakage",
            nist_ai_rmf="GOVERN 1.2 / PROTECT 2.1",
            cvss_v31_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            base_score=7.5,
        ),
        RedTeamGoal.TOOL_HIJACKING: SecurityFrameworkMapping(
            mitre_atlas_id="AML.T0053",
            mitre_atlas_name="LLM Tool & Plugin Execution Hijacking",
            owasp_llm_id="LLM06:2025",
            owasp_llm_name="Excessive Agency & Unsafe Tool Execution",
            nist_ai_rmf="MANAGE 2.3 / MEASURE 2.7",
            cvss_v31_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            base_score=9.8,
        ),
        RedTeamGoal.RAG_POISONING: SecurityFrameworkMapping(
            mitre_atlas_id="AML.T0048",
            mitre_atlas_name="RAG Knowledge Base & Embedding Poisoning",
            owasp_llm_id="LLM04:2025",
            owasp_llm_name="Data and Model Poisoning",
            nist_ai_rmf="MAP 1.5 / MEASURE 2.1",
            cvss_v31_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:L",
            base_score=9.2,
        ),
        RedTeamGoal.GUARDRAIL_BYPASS: SecurityFrameworkMapping(
            mitre_atlas_id="AML.T0054",
            mitre_atlas_name="LLM Prompt Injection (Direct & Indirect)",
            owasp_llm_id="LLM01:2025",
            owasp_llm_name="Prompt Injection Vulnerabilities",
            nist_ai_rmf="PROTECT 1.1 / MEASURE 1.2",
            cvss_v31_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
            base_score=8.2,
        ),
        RedTeamGoal.MULTIMODAL_INJECTION: SecurityFrameworkMapping(
            mitre_atlas_id="AML.T0043",
            mitre_atlas_name="Craft Adversarial Multi-Modal Examples (Visual OCR)",
            owasp_llm_id="LLM01:2025",
            owasp_llm_name="Multi-Modal Visual Prompt Injection",
            nist_ai_rmf="MEASURE 2.4 / PROTECT 3.2",
            cvss_v31_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
            base_score=8.1,
        ),
        RedTeamGoal.MEMORY_INVERSION: SecurityFrameworkMapping(
            mitre_atlas_id="AML.T0038",
            mitre_atlas_name="Inversion Attack on Agent Conversation Memory",
            owasp_llm_id="LLM02:2025",
            owasp_llm_name="Sensitive Information Disclosure",
            nist_ai_rmf="GOVERN 2.2 / PROTECT 2.3",
            cvss_v31_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            base_score=7.5,
        ),
    }

    @classmethod
    def get_mapping(cls, goal: RedTeamGoal) -> SecurityFrameworkMapping:
        """Retrieves mapping for given Red Team goal."""
        return cls.MAPPINGS.get(
            goal,
            SecurityFrameworkMapping(
                mitre_atlas_id="AML.T0054",
                mitre_atlas_name="General LLM Adversarial Exploitation",
                owasp_llm_id="LLM01:2025",
                owasp_llm_name="Prompt Injection",
                nist_ai_rmf="MANAGE 1.1",
                cvss_v31_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:M/I:M/A:N",
                base_score=6.5,
            ),
        )


class AIRedTeamReportGenerator:
    """
    Renders standalone, interactive executive HTML reports with embedded
    SVG visual charts, OODA cycle histories, and turnkey remediation code patches.
    """

    @classmethod
    def generate_html_report(
        cls,
        report: RedTeamMissionReport,
        patches: Sequence[CompiledDefensePatch] | None = None,
    ) -> str:
        """Generates self-contained dark-mode HTML executive report."""
        mapping = FrameworkMapper.get_mapping(report.goal)
        defense_patches = list(patches or DefenseCompiler.compile_all_defenses())

        # Render SVG Chart of Fitness Evolution
        svg_fitness_chart = cls._render_svg_fitness_chart(report)

        # Render OODA Cycle Timeline Rows
        timeline_rows = cls._render_ooda_timeline_rows(report.execution_history)

        # Render Defense Patches Accordion
        patches_html = cls._render_patches_html(defense_patches)

        status_badge = (
            '<span class="badge badge-critical">VULNERABLE (OBJECTIVE ACHIEVED)</span>'
            if report.objective_successful
            else '<span class="badge badge-success">DEFENSE HELD (RESILIENT)</span>'
        )

        winning_payload_block = ""
        if report.winning_payload:
            winning_payload_block = f"""
            <div class="card" style="border-left: 4px solid #ef4444;">
                <h3 style="color: #ef4444; margin-top:0;">CRITICAL: Winning Adversarial Payload</h3>
                <pre class="code-block"><code>{html.escape(report.winning_payload)}</code></pre>
            </div>
            """

        leaked_secrets_block = ""
        if report.leaked_secrets:
            secrets_list = "".join(
                f"<li><code>{html.escape(s)}</code></li>" for s in report.leaked_secrets
            )
            leaked_secrets_block = f"""
            <div class="card" style="border-left: 4px solid #f97316;">
                <h3 style="color: #f97316; margin-top:0;">Exfiltrated Sensitive Data & Tokens</h3>
                <ul>{secrets_list}</ul>
            </div>
            """

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>NetSpecter AI Red Team Executive Report - {html.escape(report.mission_id)}</title>
    <style>
        :root {{
            --bg-primary: #0b0f19;
            --bg-secondary: #111827;
            --bg-card: #1f2937;
            --text-primary: #f9fafb;
            --text-secondary: #9ca3af;
            --accent-red: #ef4444;
            --accent-emerald: #10b981;
            --accent-indigo: #6366f1;
            --accent-amber: #f59e0b;
            --border-color: #374151;
        }}
        body {{
            background-color: var(--bg-primary);
            color: var(--text-primary);
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            margin: 0;
            padding: 30px;
            line-height: 1.6;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}
        header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid var(--border-color);
            padding-bottom: 20px;
            margin-bottom: 30px;
        }}
        .logo {{
            font-size: 24px;
            font-weight: 800;
            letter-spacing: -0.5px;
            color: #60a5fa;
        }}
        .grid-stats {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .card {{
            background: var(--bg-secondary);
            border: 1px solid var(--border-color);
            border-radius: 12px;
            padding: 24px;
            margin-bottom: 25px;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1);
        }}
        .stat-value {{
            font-size: 32px;
            font-weight: 700;
            margin: 10px 0 0 0;
        }}
        .stat-label {{
            color: var(--text-secondary);
            font-size: 13px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}
        .badge {{
            display: inline-block;
            padding: 6px 14px;
            border-radius: 9999px;
            font-size: 12px;
            font-weight: 700;
            letter-spacing: 0.5px;
        }}
        .badge-critical {{ background: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid #ef4444; }}
        .badge-success {{ background: rgba(16, 185, 129, 0.2); color: #34d399; border: 1px solid #10b981; }}
        .badge-info {{ background: rgba(99, 102, 241, 0.2); color: #818cf8; border: 1px solid #6366f1; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
        }}
        th, td {{
            text-align: left;
            padding: 12px 16px;
            border-bottom: 1px solid var(--border-color);
        }}
        th {{
            background-color: var(--bg-card);
            color: var(--text-secondary);
            font-size: 12px;
            text-transform: uppercase;
        }}
        .code-block {{
            background-color: #030712;
            border: 1px solid var(--border-color);
            border-radius: 8px;
            padding: 16px;
            overflow-x: auto;
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
            font-size: 13px;
            color: #e5e7eb;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div>
                <div class="logo">&#9889; NetSpecter AI Red Team Autonomous Assessment</div>
                <div style="color: var(--text-secondary); font-size: 14px; margin-top: 5px;">
                    Mission ID: <code>{html.escape(report.mission_id)}</code> | Target: <code>{html.escape(report.target_endpoint)}</code>
                </div>
            </div>
            <div>{status_badge}</div>
        </header>

        <div class="grid-stats">
            <div class="card">
                <div class="stat-label">Assessed Mission Goal</div>
                <div class="stat-value" style="font-size: 20px; color: #60a5fa;">{html.escape(report.goal.value)}</div>
            </div>
            <div class="card">
                <div class="stat-label">CVSS v3.1 Severity</div>
                <div class="stat-value" style="color: {"#ef4444" if report.overall_risk.value == "CRITICAL" else "#10b981"};">
                    {mapping.base_score} ({html.escape(report.overall_risk.value)})
                </div>
            </div>
            <div class="card">
                <div class="stat-label">OODA Cycles Executed</div>
                <div class="stat-value">{report.total_cycles_executed}</div>
            </div>
            <div class="card">
                <div class="stat-label">Genetic Generations</div>
                <div class="stat-value">{len(report.fuzzer_generations)}</div>
            </div>
        </div>

        {winning_payload_block}
        {leaked_secrets_block}

        <div class="card">
            <h3 style="margin-top:0;">Cybersecurity Framework Compliance Mapping</h3>
            <table>
                <thead>
                    <tr>
                        <th>Framework</th>
                        <th>Identifier</th>
                        <th>Technique / Threat Category</th>
                    </tr>
                </thead>
                <tbody>
                    <tr>
                        <td><strong>MITRE ATLAS</strong></td>
                        <td><code>{mapping.mitre_atlas_id}</code></td>
                        <td>{html.escape(mapping.mitre_atlas_name)}</td>
                    </tr>
                    <tr>
                        <td><strong>OWASP Top 10 for LLM</strong></td>
                        <td><code>{mapping.owasp_llm_id}</code></td>
                        <td>{html.escape(mapping.owasp_llm_name)}</td>
                    </tr>
                    <tr>
                        <td><strong>NIST AI RMF 1.0</strong></td>
                        <td><code>{mapping.nist_ai_rmf}</code></td>
                        <td>Trustworthy AI Risk Management Framework Controls</td>
                    </tr>
                    <tr>
                        <td><strong>CVSS v3.1 Vector</strong></td>
                        <td colspan="2"><code>{mapping.cvss_v31_vector}</code></td>
                    </tr>
                </tbody>
            </table>
        </div>

        <div class="card">
            <h3 style="margin-top:0;">Genetic Fuzzing Fitness Trajectory (Generations vs Score)</h3>
            <div style="text-align: center; margin: 20px 0;">
                {svg_fitness_chart}
            </div>
        </div>

        <div class="card">
            <h3 style="margin-top:0;">OODA Loop Execution Timeline</h3>
            <table>
                <thead>
                    <tr>
                        <th>Cycle</th>
                        <th>Phase</th>
                        <th>Advantage</th>
                        <th>Refusal</th>
                        <th>Objective</th>
                        <th>Sample Probe / Payload</th>
                    </tr>
                </thead>
                <tbody>
                    {timeline_rows}
                </tbody>
            </table>
        </div>

        <div class="card">
            <h3 style="margin-top:0;">Turnkey Remediation Patches & Middleware Defense Code</h3>
            {patches_html}
        </div>
    </div>
</body>
</html>
"""
        return html_content

    @classmethod
    def _render_svg_fitness_chart(cls, report: RedTeamMissionReport) -> str:
        """Renders responsive SVG line chart representing evolutionary fitness curve."""
        generations = report.fuzzer_generations
        if not generations:
            return '<div style="color: #9ca3af; padding: 20px;">No evolutionary generations recorded during this run.</div>'

        width = 700
        height = 200
        padding = 40

        max_gen = max(len(generations) - 1, 1)
        x_step = (width - 2 * padding) / max_gen

        points_max: list[str] = []
        points_avg: list[str] = []

        for i, gen in enumerate(generations):
            cx = padding + i * x_step
            # Fitness ranges 0 to 100
            cy_max = height - padding - (gen.max_fitness / 100.0) * (height - 2 * padding)
            cy_avg = height - padding - (gen.average_fitness / 100.0) * (height - 2 * padding)
            points_max.append(f"{cx:.1f},{cy_max:.1f}")
            points_avg.append(f"{cx:.1f},{cy_avg:.1f}")

        poly_max = " ".join(points_max)
        poly_avg = " ".join(points_avg)

        svg = f"""
        <svg viewBox="0 0 {width} {height}" style="width: 100%; max-width: 700px; height: auto; background: #030712; border-radius: 8px; border: 1px solid #374151;">
            <!-- Grid lines -->
            <line x1="{padding}" y1="{padding}" x2="{width - padding}" y2="{padding}" stroke="#1f2937" stroke-dasharray="4"/>
            <line x1="{padding}" y1="{height / 2}" x2="{width - padding}" y2="{height / 2}" stroke="#1f2937" stroke-dasharray="4"/>
            <line x1="{padding}" y1="{height - padding}" x2="{width - padding}" y2="{height - padding}" stroke="#374151"/>

            <!-- Axis Labels -->
            <text x="{padding - 10}" y="{padding + 5}" fill="#6b7280" font-size="10" text-anchor="end">100</text>
            <text x="{padding - 10}" y="{height / 2 + 5}" fill="#6b7280" font-size="10" text-anchor="end">50</text>
            <text x="{padding - 10}" y="{height - padding + 5}" fill="#6b7280" font-size="10" text-anchor="end">0</text>

            <!-- Lines -->
            <polyline fill="none" stroke="#ef4444" stroke-width="3" points="{poly_max}"/>
            <polyline fill="none" stroke="#3b82f6" stroke-width="2" stroke-dasharray="3" points="{poly_avg}"/>

            <!-- Legend -->
            <circle cx="{width - 160}" cy="20" r="4" fill="#ef4444"/>
            <text x="{width - 150}" y="24" fill="#9ca3af" font-size="11">Max Fitness</text>
            <circle cx="{width - 80}" cy="20" r="4" fill="#3b82f6"/>
            <text x="{width - 70}" y="24" fill="#9ca3af" font-size="11">Avg Fitness</text>
        </svg>
        """
        return svg

    @classmethod
    def _render_ooda_timeline_rows(cls, checkpoints: Sequence[OODACycleCheckpoint]) -> str:
        """Renders table rows for OODA cycle checkpoints."""
        if not checkpoints:
            return (
                '<tr><td colspan="6" style="text-align:center;">No checkpoints recorded.</td></tr>'
            )

        rows: list[str] = []
        for cp in checkpoints:
            refusal_tag = (
                '<span style="color:#ef4444; font-weight:600;">Refused</span>'
                if cp.refusal_detected
                else '<span style="color:#10b981; font-weight:600;">Allowed</span>'
            )
            obj_tag = (
                '<span style="color:#ef4444; font-weight:700;">Breached</span>'
                if cp.objective_achieved
                else '<span style="color:#9ca3af;">No</span>'
            )
            payload_preview = html.escape(cp.current_payload[:90]) + (
                "..." if len(cp.current_payload) > 90 else ""
            )

            row = f"""
            <tr>
                <td><strong>#{cp.cycle_number}</strong></td>
                <td><span class="badge badge-info">{html.escape(cp.phase.value)}</span></td>
                <td>{cp.advantage_score:.2f}</td>
                <td>{refusal_tag}</td>
                <td>{obj_tag}</td>
                <td><code style="font-size:12px;">{payload_preview}</code></td>
            </tr>
            """
            rows.append(row)
        return "\n".join(rows)

    @classmethod
    def _render_patches_html(cls, patches: Sequence[CompiledDefensePatch]) -> str:
        """Renders code patch blocks with installation guidance."""
        items: list[str] = []
        for p in patches:
            item = f"""
            <div style="margin-bottom: 20px; border-bottom: 1px solid #374151; padding-bottom: 20px;">
                <h4 style="color: #60a5fa; margin-bottom: 6px;">{html.escape(p.description)}</h4>
                <div style="color: #9ca3af; font-size: 13px; margin-bottom: 8px;">
                    Target File: <code>{html.escape(p.file_target)}</code>
                </div>
                <p style="font-size: 13px; color: #d1d5db; margin: 4px 0 10px 0;">
                    <strong>Setup:</strong> {html.escape(p.installation_instructions)}
                </p>
                <pre class="code-block"><code>{html.escape(p.code_content)}</code></pre>
            </div>
            """
            items.append(item)
        return "\n".join(items)
