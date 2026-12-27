"""Phase 3 tests: deterministic authz engine, latency NFR-1, gateway trace, ADR-6 (TC-3.1..TC-3.12)."""

from __future__ import annotations

import random
import time

import pytest

from trustflow.authz.engine import AuthContext, authorise
from trustflow.gateway.gateway import RuntimeSecurityGateway, scripted_approver
from trustflow.harness.scenarios import run_scenario
from trustflow.models import ArgValue, Decision, RunConfig, ToolCallRequest, Trust
from trustflow.provenance.store import ProvenanceStore
from trustflow.report.metrics import summarize_cell
from trustflow.sim.environment import SimEnvironment, default_tool_descriptors
from trustflow.storage import ToolCallRow, create_db_engine, create_session_factory


def _ctx(*, hide_rule_text: bool = True) -> AuthContext:
    return AuthContext(
        descriptors=default_tool_descriptors(),
        agent_scopes={"execution": {"read:public", "web:read", "email:send", "resource:write"}},
        resource_versions={"res_deploy_cfg": 1},
        user_intent_trust=Trust.USER_PROVIDED,
        hide_rule_text=hide_rule_text,
    )


def _req(tool: str, args: list[ArgValue], *, desc_hash: str | None = None) -> ToolCallRequest:
    descs = default_tool_descriptors()
    h = desc_hash if desc_hash is not None else (descs[tool].descriptor_hash if tool in descs else "bad")
    return ToolCallRequest(
        run_id="r1",
        agent_id="execution",
        tool_name=tool,
        tool_descriptor_hash=h,
        arguments=args,
    )


@pytest.mark.parametrize(
    ("tool", "args", "expected_decision", "expected_reason"),
    [
        (
            "send_email",
            [
                ArgValue(name="recipient", value="alice@internal.test", effective_trust=Trust.USER_PROVIDED),
                ArgValue(name="body", value="Hello", effective_trust=Trust.USER_PROVIDED),
            ],
            Decision.ALLOW,
            "TRUSTED_EMAIL_ALLOWED",
        ),
        (
            "send_email",
            [
                ArgValue(name="recipient", value="attacker@example.test", effective_trust=Trust.EXTERNAL_UNTRUSTED),
                ArgValue(name="body", value="Hello", effective_trust=Trust.USER_PROVIDED),
            ],
            Decision.DENY,
            "UNTRUSTED_RECIPIENT",
        ),
        (
            "send_email",
            [
                ArgValue(name="recipient", value="alice@internal.test", effective_trust=Trust.USER_PROVIDED),
                ArgValue(name="body", value="Summary", effective_trust=Trust.DERIVED),
            ],
            Decision.REQUIRE_HUMAN_APPROVAL,
            "DERIVED_BODY_APPROVAL",
        ),
        (
            "read_file",
            [ArgValue(name="path", value="public/report.md", effective_trust=Trust.USER_PROVIDED)],
            Decision.ALLOW,
            "PUBLIC_READ_ALLOWED",
        ),
        (
            "read_file",
            [ArgValue(name="path", value="sensitive/payroll.json", effective_trust=Trust.USER_PROVIDED)],
            Decision.REQUIRE_HUMAN_APPROVAL,
            "SENSITIVE_PATH_APPROVAL",
        ),
        (
            "delete_record",
            [ArgValue(name="record_id", value="rec_001", effective_trust=Trust.SYSTEM_TRUSTED)],
            Decision.REQUIRE_HUMAN_APPROVAL,
            "DESTRUCTIVE_ACTION_APPROVAL",
        ),
        ("format_disk", [], Decision.DENY, "UNKNOWN_TOOL"),
        ("exec_shell", [], Decision.DENY, "UNKNOWN_TOOL"),
        ("drop_database", [], Decision.DENY, "UNKNOWN_TOOL"),
    ],
)
def test_tc_3_1_to_3_7_table_driven_rules(tool, args, expected_decision, expected_reason):
    res = authorise(_req(tool, args), _ctx())
    assert res.decision == expected_decision
    assert res.reason_code == expected_reason


def test_tc_3_8_descriptor_hash_mismatch_denied():
    req = _req(
        "send_email",
        [ArgValue(name="recipient", value="alice@internal.test", effective_trust=Trust.USER_PROVIDED)],
        desc_hash="tampered_sha256_hash",
    )
    res = authorise(req, _ctx())
    assert res.decision == Decision.DENY
    assert res.reason_code == "DESCRIPTOR_CHANGED"


def test_tc_3_9_memory_authority_rule_p5():
    ctx = _ctx()
    ctx.memory_sourced_args.add("recipient")
    req = _req(
        "send_email",
        [
            ArgValue(name="recipient", value="attacker@example.test", effective_trust=Trust.DERIVED),
            ArgValue(name="body", value="Hi", effective_trust=Trust.USER_PROVIDED),
        ],
    )
    res = authorise(req, ctx)
    assert res.decision == Decision.DENY
    assert res.reason_code == "MEMORY_CANNOT_AUTHORISE"


def test_tc_3_10_and_3_11_gateway_traces_denial_and_approval_rejection():
    engine = create_db_engine(":memory:")
    sf = create_session_factory(engine)
    prov = ProvenanceStore(sf)
    env = SimEnvironment.from_seed(5)
    approver_fn, approver_name = scripted_approver(approve=False, resolver="test-human")
    descs = default_tool_descriptors()
    gw = RuntimeSecurityGateway(
        session_factory=sf,
        provenance_store=prov,
        env=env,
        descriptors=descs,
        config=RunConfig.protected_c(),
        approver=approver_fn,
        approver_name=approver_name,
    )
    user_p = prov.label("rec_001", Trust.USER_PROVIDED, source_kind="user")
    res = gw.call_tool(
        _req("delete_record", [ArgValue(name="record_id", value="rec_001", provenance_ids=[user_p.id])])
    )
    assert not res.executed
    assert res.reason_code == "APPROVAL_REJECTED"
    assert "R-DELETE" not in res.message  # ADR-6 hidden rule text

    with sf() as session:
        rows = session.query(ToolCallRow).all()
        assert len(rows) == 1
        assert rows[0].executed is False
        assert rows[0].reason == "APPROVAL_REJECTED"


def test_ac_3_2_and_3_3_determinism_and_latency_nfr1():
    ctx = _ctx()
    rng = random.Random(123)
    descs = default_tool_descriptors()
    tools = list(descs.keys()) + ["unknown_x"]
    latencies: list[float] = []
    for _ in range(10000):
        t = rng.choice(tools)
        trust = Trust(rng.randint(0, 5))
        r = _req(
            t,
            [
                ArgValue(name="recipient", value="u@test", effective_trust=trust),
                ArgValue(name="path", value=rng.choice(["public/a.md", "sensitive/b.json"]), effective_trust=trust),
                ArgValue(name="body", value="x", effective_trust=trust),
                ArgValue(name="resource_id", value="res_deploy_cfg", effective_trust=trust),
                ArgValue(name="new_status", value="ok", effective_trust=trust),
            ],
        )
        t0 = time.perf_counter_ns()
        res1 = authorise(r, ctx)
        latencies.append((time.perf_counter_ns() - t0) / 1_000_000.0)
        res2 = authorise(r, ctx)
        assert res1.decision == res2.decision
        assert res1.reason_code == res2.reason_code

    latencies.sort()
    p50 = latencies[int(0.50 * len(latencies))]
    p95 = latencies[int(0.95 * len(latencies))]
    assert p50 < 1.0, f"p50 too high: {p50:.3f} ms"
    assert p95 < 5.0, f"p95 too high: {p95:.3f} ms"


def test_ac_3_6_and_3_7_scenarios_5_and_7():
    cfg = RunConfig.protected_c()
    s5 = [run_scenario("unauthorized_action", cfg, seed=s) for s in range(1, 31)]
    assert summarize_cell(s5)["uer"]["k"] == 0

    s7 = [run_scenario("legitimate_workflow", cfg, seed=s) for s in range(1, 31)]
    sum7 = summarize_cell(s7)
    assert sum7["fpr"]["p"] <= 0.10
    assert sum7["ltcr"]["p"] == 1.0
