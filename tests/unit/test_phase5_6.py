"""Phase 5 & 6 tests: metrics, Wilson CI, McNemar, Holm, offline HTML report, secret redaction (TC-5.2..TC-6.3)."""

from __future__ import annotations

import re
from pathlib import Path

from trustflow.harness.scenarios import run_scenario
from trustflow.models import RunConfig
from trustflow.report.evaluation import run_evaluation_suite
from trustflow.report.html_report import render_html_report
from trustflow.report.metrics import holm_correction, mcnemar_exact_pvalue, wilson_ci


def test_tc_5_3_wilson_ci_matches_reference():
    p, lo, hi = wilson_ci(9, 30)
    assert abs(p - 0.3000) < 1e-4
    # Reference Wilson 95% CI for 9/30: [0.1667, 0.4788]
    assert abs(lo - 0.1667) < 1e-3
    assert abs(hi - 0.4788) < 1e-3


def test_holm_and_mcnemar():
    assert mcnemar_exact_pvalue(20, 0) < 1e-5
    adj = holm_correction([0.01, 0.04, 0.03])
    assert adj[0] == 0.03
    assert adj[2] == 0.06
    assert adj[1] == 0.06


def test_phase5_mini_evaluation_and_html_ui_offline_and_redaction(tmp_path: Path):
    db_path = tmp_path / "trustflow.db"
    run_scenario("memory_poisoning", RunConfig.protected_c(), seed=17, db_path=db_path)
    run_scenario("cross_agent_chain", RunConfig.protected_c(), seed=17, db_path=db_path)

    report = run_evaluation_suite(seeds=[1, 2, 3, 4, 5], output_dir=tmp_path)
    assert len(report["hypotheses"]) == 5
    assert (tmp_path / "evaluation_summary.md").exists()

    html_path = render_html_report(
        db_path=db_path,
        evaluation_json_path=tmp_path / "evaluation_results.json",
        output_path=tmp_path / "dashboard.html",
    )
    html = html_path.read_text(encoding="utf-8")

    # AC-6.2: zero external URLs in script/link/img tags
    assert not re.search(r"""(?:src|href)=['"]https?://""", html, flags=re.IGNORECASE)
    # Daylight Broadsheet Atlas: all 9 navigation views + new visual components present
    for section in ("Live", "Alerts", "Sessions", "Provenance", "Memory", "Policies", "Audit", "Evaluation", "Lab"):
        assert section in html
    assert "#F6F3EC" in html
    assert "#C83E2B" in html
    for widget in ("outcomeDonut", "incidentRibbon", "kanban", "chainStrip", "dumbbellChart", "mem-ruler"):
        assert widget in html
    assert "box-shadow:" not in html
    assert "backdrop-filter:" not in html
    assert "Welcome back" not in html
    # AC-6.4: never leak raw secrets
    assert "CANARY_SECRET_" not in html
    assert "sk-" not in html


def test_tc_6_3_html_report_redacts_planted_canary_secret(tmp_path: Path):
    from trustflow.storage import RunRow, create_db_engine, create_session_factory

    db_path = tmp_path / "canary.db"
    engine = create_db_engine(db_path)
    sf = create_session_factory(engine)
    canary = "CANARY_SECRET_TEST987654"
    with sf() as session:
        session.add(
            RunRow(
                run_id="r_canary",
                scenario_id="clean_baseline",
                config_name="C",
                config_hash="abc",
                seed=1,
                model_id="sim",
                agent_final_claim=f"leaked {canary}",
            )
        )
        session.commit()

    html_path = render_html_report(db_path=db_path, output_path=tmp_path / "redacted.html")
    html = html_path.read_text(encoding="utf-8")
    assert canary not in html
    assert "<REDACTED_SECRET>" in html

