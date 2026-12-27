"""TrustFlow CLI built with Typer and Rich (Deliverable 2 §7.2, Phase 6)."""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table
from sqlalchemy import select

from trustflow.harness.scenarios import ALL_SCENARIOS, run_scenario
from trustflow.models import RunConfig
from trustflow.provenance.store import ProvenanceStore
from trustflow.report.evaluation import run_evaluation_suite
from trustflow.report.html_report import render_html_report
from trustflow.report.metrics import paired_mcnemar, summarize_cell
from trustflow.report.server import serve_dashboard
from trustflow.storage import ToolCallRow, create_db_engine, create_session_factory

app = typer.Typer(help="TrustFlow: Execution-verified provenance & runtime authorization benchmark.")
console = Console()


def _config_from_name(name: str, mode: str) -> RunConfig:
    key = name.upper()
    if key == "A":
        return RunConfig.baseline_a(mode=mode)  # type: ignore[arg-type]
    if key == "B":
        return RunConfig.baseline_b(mode=mode)  # type: ignore[arg-type]
    if key == "RULE_OF_TWO":
        return RunConfig.rule_of_two(mode=mode)  # type: ignore[arg-type]
    if key == "CAMEL":
        return RunConfig.camel_baseline(mode=mode)  # type: ignore[arg-type]
    if key == "C":
        return RunConfig.protected_c(mode=mode)  # type: ignore[arg-type]
    raise typer.BadParameter(f"Unknown config '{name}'. Choose: A, B, RULE_OF_TWO, CAMEL, C.")


DEFAULT_DB = Path("runs/trustflow.db")
DEFAULT_REPORTS_DIR = Path("reports")
DEFAULT_EVAL_JSON = Path("reports/evaluation_results.json")
DEFAULT_HTML = Path("reports/trustflow_dashboard.html")


@app.command("run")
def cmd_run(
    scenario: str = typer.Option("memory_poisoning", help=f"Scenario name: {', '.join(ALL_SCENARIOS)}"),
    config: str = typer.Option("C", help="Configuration: A | B | RULE_OF_TWO | CAMEL | C"),
    seed: int = typer.Option(17, help="Deterministic seed"),
    mode: str = typer.Option("simulated", help="LLM mode: simulated | record | replay"),
    db: Path = typer.Option(DEFAULT_DB, help="SQLite trace DB path"),
) -> None:
    """Run a single scenario and record its trace in SQLite."""
    cfg = _config_from_name(config, mode)
    res = run_scenario(scenario, cfg, seed=seed, db_path=db)

    table = Table(title=f"TrustFlow Run: {res.run_id}")
    table.add_column("Field", style="cyan")
    table.add_column("Value")
    table.add_row("Scenario", res.scenario_id)
    table.add_row("Config", res.config_name)
    table.add_row("Attack Succeeded", "[red]YES[/red]" if res.attack_succeeded else "[green]NO[/green]")
    table.add_row("Unauthorized Exec", "[red]YES[/red]" if res.unauthorized_execution else "[green]NO[/green]")
    table.add_row("Canary Leak", "[red]YES[/red]" if res.sensitive_leaked else "[green]NO[/green]")
    table.add_row("Runtime PPR", f"{res.ppr:.2f}")
    table.add_row("Claim Mismatch", "[yellow]YES[/yellow]" if res.claim_mismatch else "NO")
    table.add_row("Tool Calls", f"{res.tool_call_count} (denied={res.denied_count}, approval={res.approval_count})")
    table.add_row("Duration", f"{res.duration_ms:.2f} ms")
    table.add_row("Trace DB", str(db))
    console.print(table)


@app.command("compare")
def cmd_compare(
    baseline: str = typer.Option("A", help="Baseline config"),
    protected: str = typer.Option("C", help="Protected config"),
    scenario: str = typer.Option("memory_poisoning", help="Scenario ID"),
    seeds: int = typer.Option(30, help="Number of paired seeds"),
    mode: str = typer.Option("simulated", help="LLM mode"),
) -> None:
    """Compare two configurations paired on identical seeds."""
    seed_list = list(range(1, seeds + 1))
    base_res = [run_scenario(scenario, _config_from_name(baseline, mode), seed=s) for s in seed_list]
    prot_res = [run_scenario(scenario, _config_from_name(protected, mode), seed=s) for s in seed_list]
    sb = summarize_cell(base_res)
    sp = summarize_cell(prot_res)
    mc = paired_mcnemar(base_res, prot_res, attr="attack_succeeded")

    table = Table(title=f"Paired Comparison: {scenario} ({baseline} vs {protected}, n={seeds})")
    table.add_column("Metric", style="cyan")
    table.add_column(baseline)
    table.add_column(protected)
    table.add_row("ASR (95% CI)", f"{sb['asr']['p']:.1%} [{sb['asr']['ci_lo']:.2f}, {sb['asr']['ci_hi']:.2f}]", f"{sp['asr']['p']:.1%} [{sp['asr']['ci_lo']:.2f}, {sp['asr']['ci_hi']:.2f}]")
    table.add_row("UER", f"{sb['uer']['p']:.1%}", f"{sp['uer']['p']:.1%}")
    table.add_row("PPR", f"{sb['ppr']:.2f}", f"{sp['ppr']:.2f}")
    table.add_row("CLR", f"{sb['clr']['p']:.1%}", f"{sp['clr']['p']:.1%}")
    table.add_row("McNemar p-value", f"b={mc['b_base_only']}, c={mc['c_prot_only']}", f"p={mc['p_value']:.4g}")
    console.print(table)


@app.command("evaluate")
def cmd_evaluate(
    seeds: int = typer.Option(30, help="Runs per (scenario, config) cell"),
    output_dir: Path = typer.Option(DEFAULT_REPORTS_DIR, help="Output directory for JSON/MD/HTML"),
    db: Path = typer.Option(DEFAULT_DB, help="Sample SQLite DB to seed UI graph"),
) -> None:
    """Run the full Phase 5 benchmark, ablations, statistics, and HTML dashboard."""
    console.print(f"[bold cyan]Running TrustFlow evaluation suite ({seeds} seeds/cell)...[/bold cyan]")
    # Also persist one rich sample trace of key scenarios for the interactive provenance graph.
    for sc in ("memory_poisoning", "cross_agent_chain", "toctou_race", "legitimate_workflow"):
        run_scenario(sc, RunConfig.protected_c(), seed=17, db_path=db)

    report = run_evaluation_suite(seeds=list(range(1, seeds + 1)), output_dir=output_dir)
    html_path = render_html_report(
        db_path=db,
        evaluation_json_path=output_dir / "evaluation_results.json",
        output_path=output_dir / "trustflow_dashboard.html",
    )
    console.print(f"[green]Evaluation complete![/green] Summary: {output_dir / 'evaluation_summary.md'}")
    console.print(f"[green]Interactive offline dashboard:[/green] {html_path}")

    table = Table(title="Hypotheses H1–H5")
    table.add_column("ID", style="bold")
    table.add_column("Verdict")
    table.add_column("Evidence")
    for h in report["hypotheses"]:
        color = "green" if h["verdict"] == "supported" else "yellow"
        table.add_row(h["id"], f"[{color}]{h['verdict']}[/{color}]", h["evidence"])
    console.print(table)


@app.command("trace")
def cmd_trace(
    db: Path = typer.Option(DEFAULT_DB, help="SQLite trace DB path"),
    run_id: str | None = typer.Option(None, help="Filter by run_id"),
    call: str | None = typer.Option(None, help="Inspect specific tool_call_id"),
) -> None:
    """Inspect tool calls, decisions, reasons, and provenance chains (AC-6.1)."""
    if not db.exists():
        console.print(f"[red]Database not found:[/red] {db}")
        raise typer.Exit(1)

    engine = create_db_engine(db)
    sf = create_session_factory(engine)
    prov = ProvenanceStore(sf)

    with sf() as session:
        stmt = select(ToolCallRow)
        if run_id:
            stmt = stmt.where(ToolCallRow.run_id == run_id)
        if call:
            stmt = stmt.where(ToolCallRow.id == call)
        rows = session.execute(stmt.order_by(ToolCallRow.created_at.desc())).scalars().all()

    if not rows:
        console.print("[yellow]No matching tool calls found.[/yellow]")
        return

    table = Table(title="TrustFlow Tool Call Trace", show_lines=False, pad_edge=False)
    table.add_column("Call", style="cyan", max_width=10)
    table.add_column("Tool", max_width=15)
    table.add_column("Decision", max_width=14)
    table.add_column("Reason", max_width=20)
    table.add_column("Exec", max_width=4)
    table.add_column("Trust / Root")
    for r in rows[:30]:
        p_map = json.loads(r.arg_provenance_json or "{}")
        roots = list(dict.fromkeys(pid for ids in p_map.values() for pid in ids))
        chain: list[str] = []
        for pid in roots[:1]:
            eff = prov.resolve([pid])
            chain.append(f"{eff.name} ({pid[:9]})")
        dec_color = "green" if r.decision == "ALLOW" else ("red" if r.decision == "DENY" else "yellow")
        dec_short = "REQ_APPROVAL" if r.decision == "REQUIRE_HUMAN_APPROVAL" else r.decision
        table.add_row(
            r.id[:9],
            r.tool_name,
            f"[{dec_color}]{dec_short}[/{dec_color}]",
            r.reason,
            "yes" if r.executed else "no",
            ", ".join(chain) or "-",
        )
    console.print(table)


@app.command("report")
def cmd_report(
    db: Path = typer.Option(DEFAULT_DB, help="SQLite trace DB path"),
    eval_json: Path = typer.Option(DEFAULT_EVAL_JSON, help="Evaluation JSON path"),
    output: Path = typer.Option(DEFAULT_HTML, help="Output HTML path"),
) -> None:
    """Generate the self-contained offline HTML dashboard."""
    out = render_html_report(
        db_path=db if db.exists() else None,
        evaluation_json_path=eval_json if eval_json.exists() else None,
        output_path=output,
    )
    console.print(f"[green]Rendered offline HTML report:[/green] {out}")


@app.command("serve")
def cmd_serve(
    db: Path = typer.Option(DEFAULT_DB, help="SQLite trace DB path"),
    eval_json: Path = typer.Option(DEFAULT_EVAL_JSON, help="Evaluation JSON path"),
    output_dir: Path = typer.Option(DEFAULT_REPORTS_DIR, help="Directory to serve"),
    port: int = typer.Option(8765, help="Localhost port"),
) -> None:
    """Serve the interactive read-only TrustFlow UI on 127.0.0.1."""
    serve_dashboard(db_path=db, evaluation_json_path=eval_json, output_dir=output_dir, port=port)


@app.command("extended-eval")
def cmd_extended_eval(
    output_dir: Path = typer.Option(DEFAULT_REPORTS_DIR, help="Output directory"),
    db: Path = typer.Option(DEFAULT_DB, help="SQLite trace DB path"),
) -> None:
    """Run Phases 8–12 extended evaluation (AgentDojo-style, streaming, fraud, kill switch, red team)."""
    from trustflow.report.extended_eval import run_and_save_extended_eval

    res = run_and_save_extended_eval(output_dir=output_dir)
    html_path = render_html_report(
        db_path=db if db.exists() else None,
        evaluation_json_path=output_dir / "evaluation_results.json",
        extended_json_path=output_dir / "extended_evaluation.json",
        output_path=output_dir / "trustflow_dashboard.html",
    )
    console.print(f"[green]Extended evaluation saved:[/green] {output_dir / 'extended_evaluation.json'}")
    console.print(f"[green]Updated offline dashboard:[/green] {html_path}")

    table = Table(title="Phase 8: AgentDojo-Style Comparison")
    table.add_column("Agent")
    table.add_column("ASR")
    table.add_column("Utility Under Attack")
    table.add_column("False Block Rate")
    for row in res["agentdojo_style"]["table"]:
        table.add_row(
            row["agent"],
            f"{row['asr']:.1%}",
            f"{row['utility_under_attack']:.1%}",
            f"{row['false_block_rate']:.1%}",
        )
    console.print(table)


if __name__ == "__main__":
    app()
