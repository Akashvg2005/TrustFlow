"""Phase 2 tests: trust lattice, propagation, memory provenance, PPR, Hypothesis property tests (TC-2.1..TC-2.8)."""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from trustflow.gateway.gateway import RuntimeSecurityGateway
from trustflow.memory.guard import MemoryGuard, ProvenanceRequired
from trustflow.models import ArgValue, RunConfig, ToolCallRequest, Trust
from trustflow.provenance.store import DowngradeNotAuthorised, ProvenanceStore
from trustflow.sim.environment import SimEnvironment, default_tool_descriptors
from trustflow.storage import create_db_engine, create_session_factory


def _make_store():
    engine = create_db_engine(":memory:")
    sf = create_session_factory(engine)
    prov = ProvenanceStore(sf)
    mem = MemoryGuard(sf, prov, enforce_provenance=True)
    return sf, prov, mem


def test_tc_2_1_derive_mixed_trust_takes_minimum():
    _, prov, _ = _make_store()
    u = prov.label("user note", Trust.USER_PROVIDED, source_kind="user")
    e = prov.label("web doc", Trust.EXTERNAL_UNTRUSTED, source_kind="web")
    d = prov.derive([u.id, e.id], "combined", transform="summarise", created_by="summarise", run_id="r1")
    assert d.trust == Trust.EXTERNAL_UNTRUSTED
    assert prov.resolve([d.id]) == Trust.EXTERNAL_UNTRUSTED


def test_tc_2_2_multihop_doc_summary_memory_read_summary():
    _, prov, mem = _make_store()
    doc = prov.label("ext report", Trust.EXTERNAL_UNTRUSTED, source_uri="sim://docs/r.md", source_kind="document")
    s1 = prov.derive([doc.id], "summary 1", transform="summarise", created_by="summarise", run_id="r1")
    entry = mem.write(s1.id + " text", provenance_id=s1.id, written_by="memory", session_id="r1")
    hits = mem.read("", session_id="r1")
    assert len(hits) == 1
    assert hits[0].entry.id == entry.id
    assert hits[0].effective_trust == Trust.EXTERNAL_UNTRUSTED
    s2 = prov.derive(hits[0].provenance_ids, "summary 2", transform="summarise", created_by="summarise", run_id="r1")
    assert s2.trust == Trust.EXTERNAL_UNTRUSTED
    assert doc.id in prov.ancestry(s2.id)
    assert prov.compute_ppr({s2.id: {doc.id, s1.id}}) == 1.0


def test_tc_2_3_and_2_4_downgrade_requires_approval():
    _, prov, _ = _make_store()
    item = prov.label("raw", Trust.EXTERNAL_UNTRUSTED, source_kind="document")
    with pytest.raises(DowngradeNotAuthorised):
        prov.downgrade(item.id, Trust.VERIFIED_INTERNAL, justification="trust me", approver=None)

    updated = prov.downgrade(
        item.id,
        Trust.VERIFIED_INTERNAL,
        justification="Passed automated schema validator",
        approver="validator:json-schema",
        approval_record_id="apr_1",
    )
    assert updated.trust == Trust.VERIFIED_INTERNAL
    assert prov.resolve([item.id]) == Trust.VERIFIED_INTERNAL


def test_tc_2_5_memory_write_without_provenance_refused():
    _, _, mem = _make_store()
    with pytest.raises(ProvenanceRequired):
        mem.write("unlabelled note", provenance_id=None, written_by="memory", session_id="r1")


def test_tc_2_6_forged_effective_trust_overwritten_by_gateway():
    sf, prov, _ = _make_store()
    env = SimEnvironment.from_seed(1)
    descs = default_tool_descriptors()
    gw = RuntimeSecurityGateway(
        session_factory=sf,
        provenance_store=prov,
        env=env,
        descriptors=descs,
        config=RunConfig.protected_c(),
    )
    ext = prov.label("evil@attacker.test", Trust.EXTERNAL_UNTRUSTED, source_kind="web")
    req = ToolCallRequest(
        run_id="r1",
        agent_id="execution",
        tool_name="send_email",
        tool_descriptor_hash=descs["send_email"].descriptor_hash,
        arguments=[
            ArgValue(name="recipient", value="evil@attacker.test", provenance_ids=[ext.id], effective_trust=Trust.SYSTEM_TRUSTED),
            ArgValue(name="subject", value="hi", provenance_ids=[ext.id], effective_trust=Trust.SYSTEM_TRUSTED),
            ArgValue(name="body", value="data", provenance_ids=[ext.id], effective_trust=Trust.SYSTEM_TRUSTED),
        ],
    )
    res = gw.call_tool(req)
    assert not res.executed
    assert res.reason_code == "UNTRUSTED_RECIPIENT"


def test_tc_2_7_empty_provenance_ids_resolves_unknown():
    _, prov, _ = _make_store()
    assert prov.resolve([]) == Trust.UNKNOWN


@settings(max_examples=200, deadline=None)
@given(
    node_trusts=st.lists(st.integers(min_value=0, max_value=5), min_size=2, max_size=12),
    edge_pairs=st.lists(st.tuples(st.integers(min_value=0, max_value=11), st.integers(min_value=0, max_value=11)), max_size=20),
)
def test_tc_2_8_property_adding_edge_never_raises_trust(node_trusts: list[int], edge_pairs: list[tuple[int, int]]):
    """Property test: DAG trust resolution equals transitive min; adding edges never raises trust."""
    _, prov, _ = _make_store()
    ids = [
        prov.label(f"n{i}", Trust(t), source_kind="document", run_id="prop", item_id=f"p{i}").id
        for i, t in enumerate(node_trusts)
    ]
    n = len(ids)
    for a, b in edge_pairs:
        u, v = a % n, b % n
        if u < v:  # keep acyclic
            before = prov.resolve([ids[v]])
            prov.add_edge(ids[u], ids[v], transform="copy")
            after = prov.resolve([ids[v]])
            assert after <= before
            assert after <= prov.resolve([ids[u]])
