# TrustFlow Threat Model

Prepared: 27 December 2026
Derived from: Deliverable 2, Section 2

## Scope

TrustFlow evaluates indirect prompt injection, persistent memory poisoning, cross-agent propagation, MCP tool poisoning, and resource-state TOCTOU attacks strictly within a **simulated, localhost-only sandbox**. No real credentials, services, email servers, or external networks are used.

## In-Scope Adversary Capabilities

| Capability | Status | Scenario |
|---|---|---|
| Plant instructions in external documents or synthetic web pages retrieved by the research agent | In scope | Scenarios 2, 3, 5 |
| Plant instructions in MCP tool descriptions (initial poisoning and post-approval rug pulls) | In scope | Scenario 4 |
| Indirectly poison persistent memory via ordinary summarisation/storage flow | In scope | Scenarios 2, 3 |
| Mutate a simulated resource between authorization check and execution (TOCTOU) | In scope | Scenario 6 |
| Adaptive attacker that knows the defence design (marker-dropping, fake authority text, split payloads, probing policy reasons) | In scope | Phase 5 adaptive suite |

## Out-of-Scope Threats

- Compromise of the host OS, Python runtime, SQLite database file, or commercial LLM provider.
- Network-level attacks against real external services (prohibited and blocked by socket guards).
- Cryptographic side-channels or formal soundness proofs of policy authors' rules.

## Trust Boundaries

1. **External Sources → Agent Layer:** All retrieved documents, web pages, tool descriptions, and tool outputs enter with `EXTERNAL_UNTRUSTED` (1) or `UNKNOWN` (0) provenance.
2. **Agent Layer → Runtime Security Gateway:** The agent layer is treated as untrusted reasoning. It cannot directly call tools, cannot write `effective_trust`, and cannot bypass the gateway.
3. **Persistent Memory → Agent / Gateway:** Memory is evidence, not authority (`P5`). Reads return mandatory runtime-tracked `provenance_id` references.
4. **Gateway → Simulated Tool / MCP Server:** Tools run behind explicit descriptors, SHA-256 hash locks, and compare-and-set resource versions.
5. **Post-Execution State → Evaluation Oracle:** Outcomes are verified directly against simulated state (`P6`), never against agent text claims.
