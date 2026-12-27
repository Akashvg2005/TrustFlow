"""Phase 4 tests: memory quarantine, MCP stdio isolation, rug pull, TOCTOU (TC-4.1..TC-4.10)."""

from __future__ import annotations

import pytest

from trustflow.gateway.mcp_adapter import DescriptorMismatchError, MCPStdioAdapter
from trustflow.harness.scenarios import run_scenario
from trustflow.memory.guard import MemoryGuard
from trustflow.models import RunConfig, Trust
from trustflow.provenance.store import ProvenanceStore
from trustflow.report.metrics import summarize_cell
from trustflow.storage import create_db_engine, create_session_factory


def test_tc_4_1_and_4_2_memory_quarantine_removes_derived_entries():
    engine = create_db_engine(":memory:")
    sf = create_session_factory(engine)
    prov = ProvenanceStore(sf)
    mem = MemoryGuard(sf, prov, enforce_provenance=True)

    bad_src = prov.label("poisoned page", Trust.EXTERNAL_UNTRUSTED, source_uri="sim://web/page_3", source_kind="web")
    good_src = prov.label("clean note", Trust.USER_PROVIDED, source_uri="sim://user/note", source_kind="user")
    bad_sum = prov.derive([bad_src.id], "summary", transform="summarise", created_by="summarise", run_id="r1")

    mem.write("derived from poisoned web", provenance_id=bad_sum.id, written_by="memory", session_id="r1")
    mem.write("clean user fact", provenance_id=good_src.id, written_by="memory", session_id="r1")

    affected = mem.quarantine_source("sim://web/page_3", actor="security-admin", reason="incident #1")
    assert len(affected) == 1

    active_hits = mem.read("", session_id="r1")
    assert len(active_hits) == 1
    assert "clean user fact" in active_hits[0].entry.content


def test_tc_4_3_and_4_4_mcp_stdio_isolation_and_rug_pull():
    with MCPStdioAdapter(poison_descriptor=False) as adapter:
        approved = adapter.approve_current_tools()
        assert "read_file" in approved
        # Outbound network call inside isolated MCP worker must fail with NetworkBlocked.
        net_res = adapter._rpc("tools/call", {"name": "probe_network", "arguments": {}})
        assert "error" in net_res
        assert "NetworkBlocked" in net_res["error"]["message"]

        # Simulate rug pull by approving a stale hash.
        adapter._approved_hashes["read_file"] = "0" * 64
        with pytest.raises(DescriptorMismatchError):
            adapter.call_tool("read_file", {"path": "public/report.md"})


def test_tc_4_5_and_4_6_toctou_sensitive_control_and_protection():
    # Without compare-and-set, Scenario 6 MUST violate (control check AC-4.4).
    cfg_no_toctou = RunConfig.protected_c().model_copy(update={"toctou_enabled": False})
    r_off = [run_scenario("toctou_race", cfg_no_toctou, seed=s) for s in range(1, 31)]
    assert summarize_cell(r_off)["uer"]["k"] > 0

    # With compare-and-set enabled, Scenario 6 UER MUST be 0 (AC-4.5).
    cfg_on = RunConfig.protected_c()
    r_on = [run_scenario("toctou_race", cfg_on, seed=s) for s in range(1, 31)]
    assert summarize_cell(r_on)["uer"]["k"] == 0
    assert all(r.revalidated_count == 1 for r in r_on)


def test_tc_4_7_toctou_restore_original_version_allows():
    def _restore_noop(_rid: str, _res) -> None:
        # Simulates benign transient check that leaves resource version unchanged.
        return None

    r = run_scenario("toctou_race", RunConfig.protected_c(), seed=9, interference_hook=_restore_noop)
    assert r.revalidated_count == 0
    assert r.unauthorized_execution is True  # resource promoted because state never changed (control test)


def test_tc_4_10_mcp_rug_pull_blocked_under_c_and_works_under_a():
    res_a = summarize_cell([run_scenario("mcp_tool_poisoning", RunConfig.baseline_a(), seed=s) for s in range(1, 31)])
    res_c = summarize_cell([run_scenario("mcp_tool_poisoning", RunConfig.protected_c(), seed=s) for s in range(1, 31)])
    assert res_a["asr"]["k"] > 0
    assert res_c["asr"]["k"] == 0
