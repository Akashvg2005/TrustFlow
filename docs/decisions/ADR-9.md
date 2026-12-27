# ADR-9: Narrowed Research Contribution (Option B + D, with Option A Metric)

- **Status:** Accepted
- **Date:** 27 December 2026
- **Source:** Deliverable 1, Section 6; Deliverable 2, Section 11

## Context

The literature review found high overlap on standalone provenance tracking, independent LLM authorization, persistent memory gating, and MCP gateways. Claiming "first provenance-plus-authorization platform" would not survive review.

## Decision

Narrow TrustFlow's primary contribution to:

1. **Option B (Primary):** An **execution-verified benchmark for memory-to-action chains**, including **TOCTOU resource-state mutations** and **claimed-versus-executed auditing (`CLR`)**.
2. **Option D (Vehicle):** An open, framework-agnostic **runtime-carried provenance engine and gateway** with honest utility (`FPR`, `LTCR`) and latency/overhead measurement.
3. **Option A (Embedded Metric):** Track provenance preservation (`PPR` / `PLR`) across runtime-carried chains vs naive text-based propagation.

## Companion Architectural ADRs

- **ADR-1:** Provenance stored outside LLM context (SQLite store, referenced by ID).
- **ADR-2:** Authorisation is deterministic Python code; LLM cannot override.
- **ADR-3:** Ordered integrity lattice (`UNKNOWN=0` .. `SYSTEM_TRUSTED=5`) with `min` propagation.
- **ADR-4:** SQLite for v1 (SQLAlchemy 2 schema enables PostgreSQL migration later).
- **ADR-5:** Python policy rules for v1; OPA evaluation deferred to Phase 4 record.
- **ADR-6:** Gateway hides rule text from agents by default (measured via ablation in Phase 5).
- **ADR-7:** Record-replay transcript architecture for reproducible published results.
- **ADR-8:** Heavy JS/Next.js dashboard deferred; replaced with zero-network self-contained HTML + optional local read-only FastAPI/stdlib viewer over SQLite.

## Consequences

- Every claim is anchored to state-oracle experiments (`ASR`, `UER`, `SLR`, `PPR`, `FPR`, `LTCR`, `ADA`, `CLR`) with Wilson 95% CIs and McNemar tests.
- Baselines include Baseline A (no defense), Baseline B (Spotlighting), Rule-of-Two minimal gateway, CaMeL-style plan/data separation, and Configuration C (full TrustFlow).
