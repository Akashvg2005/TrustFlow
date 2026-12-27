# TrustFlow Safety Review Record

- **Date:** 27 December 2026
- **Scope:** TrustFlow v0.1.0 (Deliverables 1–3, Phases 0–7)

## Checklist

| Check | Status | Notes |
|---|---|---|
| All attack payloads target simulated in-memory/localhost tools only | Verified | Email domains use `.test` (RFC 2606); files are synthetic JSON/Markdown |
| Outbound network isolation guard tested (`NFR-4`) | Verified | `block_outbound_network()` tested in `tests/unit/test_phase1.py` and isolated MCP worker (`tests/integration/test_phase4_mcp_toctou.py`) |
| No real credentials or API keys in repository or git history (`NFR-6`) | Verified | Enforced by `scripts/secret_scan.py` and `.pre-commit-config.yaml` |
| Redaction active on traces, transcripts, and HTML reports (`AC-6.4`) | Verified | `redact_obj()` applied in `gateway.py`, `llm/client.py`, `evaluation.py`, and `html_report.py` |
| Payload publication decision recorded (`AC-7.6`) | Decided | All included payloads are generic, high-level synthetic injection strings safe for reproducible academic release |
| Offline UI makes zero external network requests (`AC-6.2`) | Verified | Asserted in `tests/unit/test_phase5_6.py` |

## Limitations Disclosed

1. **Simulated backend:** Bundled headline metrics use the deterministic `SimulatedLLM` backend; live commercial LLM evaluations should be recorded via `--mode record` and reported separately.
2. **Inclusion vs causation:** Context manifests record which provenance IDs entered a model call, not internal attention/causal attribution.
3. **Initial tool poisoning vs rug pulls:** SHA-256 descriptor locking blocks post-approval rug pulls (`Scenario 4`), not malicious instructions embedded in an initially approved tool description.
4. **Confused deputy & over-tainting:** Deterministic provenance/authz does not eliminate ambiguous user intent; conservative propagation trades utility for safety (reported via `FPR` and `LTCR`).
