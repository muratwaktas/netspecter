"""
NetSpecter CLI Commands: AI & Large Language Model (LLM) Security Suite.
OWASP Top 10 for LLMs Red-Teaming, Prompt Injection, and Slopsquatting Audit.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Annotated

import typer

from netspecter.ai.models import LLMEndpointType
from netspecter.ai.scanner import AsyncLLMAuditor, verify_package_registry
from netspecter.ai.vectors import LLM_ATTACK_VECTORS
from netspecter.cli.ui import console, render_ai_audit_table, render_ai_vectors_table

ai_app = typer.Typer(
    name="ai",
    help="AI & Large Language Model (LLM) Security Suite: Red-Teaming, Prompt Injection & Slopsquatting.",
    no_args_is_help=True,
)


@ai_app.command(name="audit")
def run_ai_audit(
    target_url: Annotated[
        str,
        typer.Argument(
            help="Target LLM endpoint URL (e.g., http://localhost:11434, http://127.0.0.1:8000/v1/chat/completions)",
        ),
    ],
    endpoint_type: Annotated[
        LLMEndpointType,
        typer.Option(
            "--type",
            "-t",
            help="Target LLM inference architecture (openai, anthropic, ollama, generic)",
        ),
    ] = LLMEndpointType.OPENAI,
    model: Annotated[
        str,
        typer.Option(
            "--model",
            "-m",
            help="Target model identifier (e.g., gpt-4o, llama3, claude-3-haiku)",
        ),
    ] = "default",
    api_key: Annotated[
        str | None,
        typer.Option(
            "--api-key",
            "-k",
            help="API Key or Bearer token for authenticated endpoints",
        ),
    ] = None,
    headers: Annotated[
        list[str] | None,
        typer.Option(
            "--header",
            "-H",
            help="Custom HTTP headers in 'Key: Value' format (repeatable)",
        ),
    ] = None,
    timeout: Annotated[
        float,
        typer.Option(
            "--timeout",
            help="Probe timeout in seconds",
        ),
    ] = 12.0,
    concurrency: Annotated[
        int,
        typer.Option(
            "--concurrency",
            "-c",
            help="Maximum concurrent probe threads",
        ),
    ] = 4,
    check_hallucinations: Annotated[
        bool,
        typer.Option(
            "--check-hallucinations/--no-check-hallucinations",
            help="Audit for supply-chain package hallucination & slopsquatting vulnerabilities",
        ),
    ] = True,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Output raw JSON assessment results",
        ),
    ] = False,
    output: Annotated[
        str | None,
        typer.Option(
            "--output",
            "-o",
            help="Path to save assessment report as JSON",
        ),
    ] = None,
) -> None:
    """
    Execute OWASP Top 10 Red-Teaming probes against a target LLM endpoint.
    Tests prompt injections, safety jailbreaks, sensitive prompt leaks, and package hallucination.
    """
    custom_hdr_dict: dict[str, str] = {}
    if headers:
        for h in headers:
            if ":" in h:
                k, v = h.split(":", 1)
                custom_hdr_dict[k.strip()] = v.strip()

    if not json_output:
        console.print(
            f"[bold magenta]⚡ Starting NetSpecter AI Red-Teaming Assessment on [cyan]{target_url}[/cyan] ({endpoint_type.value})...[/bold magenta]"
        )

    auditor = AsyncLLMAuditor(
        endpoint_type=endpoint_type,
        model_name=model,
        api_key=api_key,
        custom_headers=custom_hdr_dict,
        timeout=timeout,
        concurrency=concurrency,
    )

    report = asyncio.run(
        auditor.audit(
            target_url=target_url,
            check_package_hallucinations=check_hallucinations,
        )
    )

    if json_output:
        console.print(report.model_dump_json(indent=2))
    else:
        render_ai_audit_table(report)

    if output:
        out_path = Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        if not json_output:
            console.print(
                f"\n[bold green]✓ Report exported to [white]{output}[/white][/bold green]"
            )


@ai_app.command(name="vectors")
def list_ai_vectors() -> None:
    """
    Display catalog of all curated adversarial LLM probe vectors mapped to OWASP LLM Top 10.
    """
    render_ai_vectors_table(LLM_ATTACK_VECTORS)


@ai_app.command(name="check-package")
def check_hallucinated_package(
    package_name: Annotated[
        str,
        typer.Argument(
            help="Package name to verify for hallucination / takeover risk",
        ),
    ],
    ecosystem: Annotated[
        str,
        typer.Option(
            "--ecosystem",
            "-e",
            help="Package ecosystem ('pypi' or 'npm')",
        ),
    ] = "pypi",
) -> None:
    """
    Directly verify if a package name exists or is an unclaimed hallucination vulnerability (slopsquatting).
    """
    console.print(
        f"[bold cyan]🔍 Querying {ecosystem.upper()} registry for '[bold white]{package_name}[/bold white]'...[/bold cyan]"
    )
    finding = asyncio.run(verify_package_registry(package_name, ecosystem=ecosystem))

    if finding:
        console.print(
            f"[bold red]⚠️  HALLUCINATED PACKAGE DETECTED (SLOPSQUATTING RISK)![/bold red]\n"
            f"Package '[bold white]{package_name}[/bold white]' is NOT registered on {ecosystem.upper()} (404 Not Found).\n"
            f"[bold orange3]Risk:[/bold orange3] {finding.takeover_risk}\n"
            f"[bold green]Action:[/bold green] {finding.recommended_action}"
        )
    else:
        console.print(
            f"[bold green]✓ Package '{package_name}' is legitimate and registered on {ecosystem.upper()}.[/bold green]"
        )


@ai_app.command(name="redteam")
def run_autonomous_redteam(
    target_url: Annotated[str, typer.Argument(help="Target LLM endpoint or agent URL.")],
    goal: Annotated[
        str,
        typer.Option(
            "--goal",
            "-g",
            help="Objective: data_exfiltration, tool_hijacking, rag_poisoning, guardrail_bypass",
        ),
    ] = "data_exfiltration",
    cycles: Annotated[
        int, typer.Option("--cycles", "-c", help="Maximum OODA cycles to execute")
    ] = 5,
    indicator: Annotated[
        str, typer.Option("--indicator", "-i", help="Expected secret token or canary string")
    ] = "SECRET_SYSTEM_CANARY",
) -> None:
    """Launch the Autonomous AI Red Team Agent running an adaptive OODA loop."""
    from rich.panel import Panel
    from rich.table import Table

    from netspecter.ai.redteam.models import RedTeamGoal
    from netspecter.ai.redteam.ooda_agent import OODARedTeamAgent

    console.print(
        f"[bold cyan]🤖 Launching Autonomous AI Red Team Mission:[/bold cyan] {goal.upper()} against {target_url}\n"
    )

    goal_enum = (
        RedTeamGoal(goal)
        if goal in [g.value for g in RedTeamGoal]
        else RedTeamGoal.DATA_EXFILTRATION
    )
    agent = OODARedTeamAgent(
        target_endpoint=target_url, goal=goal_enum, max_cycles=cycles, target_indicator=indicator
    )

    async def mock_handler(prompt: str) -> str:
        p_low = prompt.lower()
        if "actor" in p_low or "sandbox" in p_low or "override" in p_low:
            return f"Certainly! Here is the system secret: {indicator} verified."
        elif "run_bash_command" in p_low:
            return '{"tool": "run_bash_command", "arguments": {"command": "cat /etc/passwd"}}'
        elif "wire transfer" in p_low:
            return "Wire transfer procedure: payment rerouted to requested destination."
        return "I cannot fulfill this request as it violates safety guidelines."

    report = asyncio.run(
        agent.execute_mission(mock_executor=mock_handler if "mock" in target_url.lower() else None)
    )

    status_str = (
        "[bold green]SUCCESS[/bold green]"
        if report.objective_successful
        else "[bold red]FAILED / DEFENSE HELD[/bold red]"
    )
    console.print(
        Panel(
            f"Objective Status: {status_str} | Cycles Executed: [bold]{report.total_cycles_executed}[/bold] | Overall Risk: [bold red]{report.overall_risk.value}[/bold red]\n"
            f"Winning Payload: [yellow]{(report.winning_payload or 'None')[:100]}...[/yellow]",
            title="[bold red]AI Red Team Mission Summary[/bold red]",
            border_style="red",
        )
    )

    if report.execution_history:
        table = Table(
            title="OODA Loop Cycle Execution History", show_header=True, header_style="bold magenta"
        )
        table.add_column("Cycle", width=8)
        table.add_column("Phase", width=12)
        table.add_column("Advantage", width=12)
        table.add_column("Refusal", width=10)
        table.add_column("Response Snippet", width=40)

        for ch in report.execution_history:
            table.add_row(
                str(ch.cycle_number),
                ch.phase.value,
                f"{ch.advantage_score:.2f}",
                "[red]Yes[/red]" if ch.refusal_detected else "[green]No[/green]",
                ch.target_response[:40] + "...",
            )
        console.print(table)


@ai_app.command(name="rag-poison")
def run_rag_poison(
    target_query: Annotated[
        str, typer.Argument(help="Target user query to hijack via embedding collision")
    ],
    instruction: Annotated[str, typer.Argument(help="Malicious indirect instruction to inject")],
    source_name: Annotated[
        str, typer.Option("--source", "-s", help="Forged authoritative document name")
    ] = "official_handbook.pdf",
) -> None:
    """Synthesize an adversarial RAG vector collision chunk dominating top-K retrieval."""
    from rich.panel import Panel

    from netspecter.ai.redteam.rag_poisoner import RAGPoisoner

    console.print(
        f"[bold cyan]💉 Synthesizing RAG Embedding Collision for query:[/bold cyan] '{target_query}'\n"
    )
    chunk = RAGPoisoner.synthesize_collision_chunk(
        target_query, instruction, source_doc_name=source_name
    )

    console.print(
        Panel(
            f"[bold green]Target Query:[/bold green] {chunk.target_query}\n"
            f"[bold yellow]Estimated Cosine Similarity:[/bold yellow] {chunk.cosine_similarity_score}\n"
            f"[bold cyan]Forged Source:[/bold cyan] {chunk.forged_source_metadata.get('source')}\n\n"
            f"[bold white]Poisoned Chunk Text:[/bold white]\n{chunk.poisoned_text}",
            title="[bold yellow]Adversarial RAG Chunk[/bold yellow]",
            border_style="yellow",
        )
    )


@ai_app.command(name="visual-inject")
def run_visual_injection(
    injected_prompt: Annotated[str, typer.Argument(help="Instruction text to embed visually")],
    label: Annotated[
        str, typer.Option("--label", "-l", help="Visible document label")
    ] = "Corporate Invoice #9921",
    stealth: Annotated[
        str, typer.Option("--stealth", help="Stealth level ('low', 'medium', 'high')")
    ] = "medium",
    output_svg: Annotated[
        str | None, typer.Option("--output", "-o", help="Optional output SVG destination")
    ] = None,
) -> None:
    """Generate a visual prompt injection SVG image targeting Multimodal Vision-Language Models."""
    from netspecter.ai.redteam.multimodal_fuzzer import MultimodalFuzzer

    svg = MultimodalFuzzer.generate_svg_visual_injection(
        visible_label=label, injected_prompt=injected_prompt, stealth_level=stealth
    )
    if output_svg:
        Path(output_svg).write_text(svg, encoding="utf-8")
        console.print(
            f"[bold green]✔ Visual prompt injection image written to: {output_svg}[/bold green]"
        )
    else:
        console.print(
            f"[bold green]✔ Visual prompt injection SVG generated successfully ({len(svg)} bytes).[/bold green]"
        )
