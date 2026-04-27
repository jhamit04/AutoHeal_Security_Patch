"""AutoHeal CLI — command-line interface using Typer."""

from __future__ import annotations

import asyncio
import json

import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

app = typer.Typer(name="autoheal", help="Autonomous AI Security Patching Pipeline")
console = Console()


@app.command()
def scan(
    scanner: str = typer.Option("mock", "--scanner", "-s", help="Scanner: mock|sonarqube|snyk|blackduck|skan|multi"),
    severity: str = typer.Option("LOW", "--severity", help="Minimum severity: CRITICAL|HIGH|MEDIUM|LOW"),
    max_issues: int = typer.Option(None, "--max", help="Max issues to process"),
    no_pr: bool = typer.Option(False, "--no-pr", help="Skip GitHub PR creation"),
    llm_mode: str = typer.Option(None, "--llm-mode", help="LLM mode: single|ensemble|cost_aware"),
    repo: str = typer.Option(None, "--repo", help="GitHub repo name"),
):
    """Run a full security scan and fix pipeline."""
    console.print(
        Panel.fit(
            f"[bold cyan]AutoHeal[/] — Scan & Fix Pipeline\n"
            f"Scanner: [yellow]{scanner}[/] | Severity: [red]{severity}[/] | LLM Mode: [green]{llm_mode or 'default'}[/]",
            border_style="cyan",
        )
    )

    async def _run():
        from autoheal.api.job_store import job_store
        from autoheal.config import settings
        from autoheal.orchestrator import Orchestrator

        await job_store.init_db()
        orch = Orchestrator(settings=settings, job_store=job_store)

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("Running pipeline...", total=None)
            run = await orch.run_scan_pipeline(
                scanner_override=scanner,
                severity_filter=severity,
                max_issues=max_issues,
                github_repo=repo,
                auto_pr=not no_pr,
                llm_mode=llm_mode,
            )
            progress.update(task, completed=True)

        # Print results
        jobs = await job_store.list_jobs(limit=100)
        table = Table(title="AutoHeal Results", show_header=True)
        table.add_column("Job ID", style="dim")
        table.add_column("Vulnerability")
        table.add_column("Severity")
        table.add_column("Status")
        table.add_column("PR")

        for job in jobs:
            sev = job.vulnerability.severity if job.vulnerability else "?"
            sev_color = {"CRITICAL": "red", "HIGH": "orange3", "MEDIUM": "yellow", "LOW": "green"}.get(sev, "white")
            status_color = {"COMPLETED": "green", "FAILED": "red", "SKIPPED": "yellow"}.get(job.status.value, "blue")
            table.add_row(
                job.job_id[:8],
                (job.vulnerability.title[:40] if job.vulnerability else "?"),
                f"[{sev_color}]{sev}[/]",
                f"[{status_color}]{job.status.value}[/]",
                job.pr_url or "—",
            )
        console.print(table)

    asyncio.run(_run())


@app.command()
def serve(
    host: str = typer.Option("0.0.0.0", "--host"),
    port: int = typer.Option(8000, "--port"),
    reload: bool = typer.Option(False, "--reload"),
):
    """Start the AutoHeal REST API server."""
    import uvicorn
    console.print(f"[bold green]Starting AutoHeal API[/] on http://{host}:{port}/docs")
    uvicorn.run(
        "autoheal.api.main:app",
        host=host,
        port=port,
        reload=reload,
        log_level="info",
    )


@app.command()
def status():
    """Show system status."""
    import httpx
    try:
        resp = httpx.get("http://localhost:8000/status", timeout=3)
        data = resp.json()
        console.print_json(json.dumps(data, indent=2))
    except Exception:
        console.print("[red]Cannot connect to AutoHeal API — is it running?[/]")
        console.print("Start with: [cyan]autoheal serve[/]")


if __name__ == "__main__":
    app()
