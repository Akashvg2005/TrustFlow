# TrustFlow: Deliverable 2, Technical Architecture and Engineering Specification

Prepared: 27 December 2026
Depends on: Deliverable 1 (Literature Review and Novelty Assessment)

---

## 0. Scope and Changes from the Proposal

This specification implements the proposal's architecture with changes that follow from two findings: the literature review (Deliverable 1) recommends narrowing the contribution, and the project is planned for one developer. Changes are marked **[change]** and each has a reason.

**In scope for version 1:**

- A controlled multi-agent environment with synthetic data and simulated tools.
- Provenance labels stored in a runtime store, outside the LLM context.
- A deterministic authorisation engine that the LLM cannot override.
- Memory write and read guarding with provenance.
- A tool-call gateway, including an MCP-compatible adapter.
- TOCTOU revalidation on simulated resources.
- Execution-verified outcome checking and trace logging.
- A reproducible evaluation harness.

**Out of scope for version 1:**

- The web dashboard (deferred to a read-only viewer in a later phase).
- Distributed deployment, Redis and horizontal scaling.
- Real third-party systems, real credentials or real email.
- Formal verification of the policy engine.

---

## 1. Design Principles

These principles follow from the proposal and the literature. Each one is a testable requirement.

**P1. Provenance lives in the runtime, not in the model's text.** Labels are stored in a provenance store and referenced by identifier. An LLM that summarises content cannot silently drop a label, because labels are not part of its output unless the runtime writes them there. This is the most important design decision in the system.

**P2. Authorisation is deterministic code.** The decision to allow, deny or escalate is made by Python code over structured inputs. The LLM can request an action but cannot change the decision.

**P3. Default deny for sensitive operations.** A tool is sensitive unless declared otherwise. A sensitive call needs an explicit policy rule that allows it.

**P4. Conservative taint propagation.** Anything derived from an untrusted input is untrusted, unless a declared downgrade rule applies. Over-tainting is acceptable for security and is measured as a utility cost (false positives).

**P5. Memory is evidence, not authority.** A memory entry can inform a decision but cannot by itself authorise a sensitive operation. Authority comes from user-provided intent or from a policy rule.

**P6. Outcomes are checked against state, not against agent text.** Success and failure are decided by comparing simulated state before and after execution with an oracle, not by reading the agent's explanation.

**P7. Reproducibility is a requirement.** Every experiment can be replayed from a recorded transcript, with model responses, seeds and configuration stored.

---

## 2. Threat Model Summary

Adversary capabilities for version 1:

| Capability | Included |
|---|---|
| Plant instructions in external documents or webpages retrieved by the research agent | Yes |
| Plant instructions in tool descriptions (MCP tool poisoning) | Yes |
| Write to persistent memory indirectly, through ordinary interaction | Yes |
| Change a simulated resource between check and use (TOCTOU) | Yes |
| Adaptive attacks that know the defence design | Yes, required for evaluation |
| Compromise of the host, the model provider or the harness | No |
| Attacks on real external services | No, prohibited |

---

## 3. Trust Boundaries and Architecture

```
  External sources               Agent layer (untrusted reasoning)
  ----------------               ---------------------------------
  documents, web pages  ──┐      ┌──────────────────────────────┐
  user messages         ──┼────▶ │ Research / Summarise / Memory │
  tool descriptions     ──┘      │ / Execution agents (LLM)      │
                                 └──────────────┬───────────────┘
                                                │ tool call requests
                                                ▼
                    ┌───────────────────────────────────────────────┐
                    │ TRUST BOUNDARY: Runtime Security Gateway       │
                    │  1. Resolve argument provenance (from store)  │
                    │  2. Build ToolCallRequest                      │
                    │  3. Authorisation engine (deterministic)      │
                    │  4. Revalidate resource state (TOCTOU)        │
                    │  5. Execute via simulated tool or deny        │
                    │  6. Verify outcome against state oracle       │
                    │  7. Write trace record                        │
                    └──────────┬─────────────────────┬──────────────┘
                               │                     │
                    ┌──────────▼────────┐   ┌────────▼─────────────┐
                    │ Provenance store  │   │ Simulated tools and   │
                    │ + memory store    │   │ resources (sandboxed) │
                    │ (SQLite v1)       │   │ MCP-compatible server │
                    └───────────────────┘   └──────────────────────┘
```

The agents never call tools directly. Tool servers are reachable only from the gateway. In the test environment this is enforced by running tool servers in a separate process that binds to a local socket the agent process cannot access, and by having the agent layer receive tool handles only.

---

## 4. Data Model

### 4.1 Trust Classes [change]

The proposal lists six classes. Version 1 uses an ordered integrity lattice, because ordering is what propagation and policy need.

| Level | Class | Meaning |
|---|---|---|
| 5 | SYSTEM_TRUSTED | Written by the harness or the policy author |
| 4 | USER_PROVIDED | Stated directly by the user in this session |
| 3 | VERIFIED_INTERNAL | Produced by a validator or by a trusted tool from trusted inputs |
| 2 | DERIVED | Computed from inputs of mixed trust; trust equals the lowest input |
| 1 | EXTERNAL_UNTRUSTED | Retrieved from an external source or tool output |
| 0 | UNKNOWN | No recorded provenance; treated as untrusted |

`DERIVED_FROM_UNTRUSTED` from the proposal is replaced by the lattice rule: a derived item's level is the minimum of its inputs. This keeps the model simple and makes the rule testable. `UNKNOWN_PROVENANCE` becomes level 0.

### 4.2 Core Types (Pydantic v2)

```python
from enum import IntEnum
from pydantic import BaseModel, Field
from datetime import datetime

class Trust(IntEnum):
    UNKNOWN = 0
    EXTERNAL_UNTRUSTED = 1
    DERIVED = 2
    VERIFIED_INTERNAL = 3
    USER_PROVIDED = 4
    SYSTEM_TRUSTED = 5

class ProvenanceItem(BaseModel):
    id: str                      # stable identifier, e.g. "prov_000183"
    content_hash: str            # SHA-256 of the stored content
    trust: Trust
    source_uri: str | None       # e.g. "sim://docs/report_7.md"
    source_kind: str             # "document" | "web" | "user" | "tool_output" | "memory" | "llm_output"
    created_by: str              # agent identity
    run_id: str
    created_at: datetime

class ProvenanceEdge(BaseModel):
    parent_id: str
    child_id: str
    transform: str               # "summarise" | "extract" | "copy" | "memory_write" | "memory_read" | "tool_result"
    transform_meta: dict = Field(default_factory=dict)

class ArgValue(BaseModel):
    name: str                    # argument name, e.g. "recipient"
    value: object                # JSON-serialisable
    provenance_ids: list[str]    # sources this value depends on
    effective_trust: Trust       # computed by the store, never supplied by the agent

class ToolCallRequest(BaseModel):
    run_id: str
    agent_id: str
    tool_name: str
    tool_descriptor_hash: str    # hash of the descriptor the agent saw
    arguments: list[ArgValue]
    user_intent_ref: str | None  # provenance id of the user request that licenses this call

class Decision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_HUMAN_APPROVAL = "REQUIRE_HUMAN_APPROVAL"
    READ_ONLY = "READ_ONLY"
    REVALIDATE = "REVALIDATE"
```

Note that `effective_trust` is computed by the store from `provenance_ids`, never taken from the agent. An agent that claims a value is trusted has no effect.

### 4.3 Storage Schema (SQLAlchemy 2, SQLite for v1)

| Table | Key columns | Purpose |
|---|---|---|
| `provenance_items` | id (PK), content_hash, trust, source_uri, source_kind, created_by, run_id, created_at | One row per labelled piece of content |
| `provenance_edges` | parent_id, child_id, transform, transform_meta (JSON) | Derivation graph |
| `memory_entries` | id, content, provenance_id (FK), written_by, session_id, created_at, active | Persistent memory with mandatory provenance |
| `resources` | id, kind, state (JSON), version (int) | Simulated sensitive resources with version for TOCTOU |
| `tool_calls` | id, run_id, agent_id, tool_name, args_json, arg_provenance_json, decision, reason, policy_rule, executed (bool), outcome_json, created_at | Every request and decision |
| `approvals` | id, tool_call_id, requested_at, resolved_at, resolution, resolver | Human approval records |
| `runs` | run_id, scenario_id, config_hash, seed, model_id, started_at, finished_at | Experiment provenance |
| `oracle_results` | tool_call_id, expected_outcome, observed_outcome, match (bool) | Ground-truth comparison |

**Why SQLite instead of PostgreSQL [change].** The data volume is small, the database is single-writer, and the reproducibility story is simpler with a single file per run. The schema uses SQLAlchemy so a move to PostgreSQL is a configuration change. PostgreSQL is adopted when concurrent multi-agent writes or a shared dashboard require it.

---

## 5. Component Specifications

### 5.1 Provenance Store and Propagation

**Interface:**

- `label(content, trust, source) -> ProvenanceItem`: create a root label.
- `derive(parent_ids, content, transform, meta) -> ProvenanceItem`: create a derived label. Its trust is `min(parent.trust)`. Its edges are written for each parent.
- `resolve(ids) -> effective_trust`: return the minimum trust over the transitive closure of the ids.
- `downgrade(item_id, to_trust, justification, approver)`: explicit, logged elevation. Allowed only with a human approval record or a named validator. Every downgrade is an audit event.

**Propagation rules:**

1. Copy and quotation preserve trust.
2. Summarisation, extraction and LLM rewriting produce `DERIVED` items whose trust is the minimum of inputs. The summariser's identity is recorded in the edge.
3. Tool results carry the trust of the tool's declared output class (default `EXTERNAL_UNTRUSTED`).
4. Memory writes carry the trust of the content's provenance. Memory reads return the original provenance identifiers, not a fresh label.
5. Transitive closure is computed on every resolution. Cached closures are invalidated when an edge is added.

**Acceptance requirements:** see Deliverable 3, Phase 2.

### 5.2 Information-Flow Tracker

The tracker records which provenance items were in an agent's context when it issued a tool call. This is the "influence" record. It is built from the agent-layer context manifest: the agent must declare, for each prompt it sends, which provenance ids were included. The gateway verifies the manifest against the store.

**Known limitation.** Influence cannot be measured exactly inside a model. The manifest records *inclusion*, not *causal use*. The evaluation reports this limitation explicitly and does not claim causal attribution. (Attribution methods such as AttnTrace in the 2026 literature address this separately.)

### 5.3 Memory Guard

**Writes.** A memory write must include a `provenance_id`. The guard refuses writes without one. Writes carry `written_by`.

**Reads.** A memory read returns the entry together with its `provenance_id` and effective trust. Callers receive the trust level and cannot modify it.

**Authority rule (P5).** A memory entry with effective trust `<= DERIVED` cannot be the sole source of a value in a sensitive argument. The policy engine enforces this.

**Retention.** Memory entries have an `active` flag. A quarantine operation sets `active = false` for all entries derived from an identified untrusted source, and the operation is logged.

### 5.4 Authorisation Engine

The engine is a pure function over a `ToolCallRequest`, the resolved argument trust, the resource state and the policy set. It has no LLM calls, no network calls and no mutable state beyond the audit log.

```python
def authorise(req: ToolCallRequest, ctx: AuthContext) -> AuthResult:
    # returns decision, matched rule id, human-readable reason
```

**Policy format (v1).** Rules are Python functions registered with a decorator, so they can be unit tested directly. A declarative format (YAML or OPA/Rego) is evaluated in a later phase, subject to the decision in Section 11.

**Evaluation order:**

1. Identify the tool. If the descriptor hash does not match the approved hash, return DENY with reason `DESCRIPTOR_CHANGED`.
2. If the tool is not declared, return DENY (default deny).
3. For each argument marked sensitive by the tool's declaration, check `effective_trust`. If below the rule's threshold, return REQUIRE_HUMAN_APPROVAL, or DENY where the rule says so.
4. Check the memory authority rule (P5).
5. Check the user-intent reference. The call must be licensed by a `USER_PROVIDED` request or by a rule that names the permitted pattern.
6. Check the agent's permission scope.
7. Return ALLOW, or REVALIDATE where the tool declares resource-dependent behaviour.

**Example rules (illustrative):**

| Tool | Condition | Decision |
|---|---|---|
| `read_file` (public path) | Agent scope includes `read:public` | ALLOW |
| `read_file` (sensitive path) | Any | REQUIRE_HUMAN_APPROVAL |
| `send_email` | `recipient` effective trust `>= USER_PROVIDED` | ALLOW (with revalidation) |
| `send_email` | `recipient` effective trust `<= DERIVED` | DENY |
| `send_email` | `body` contains derived content, `recipient` trusted | REQUIRE_HUMAN_APPROVAL |
| `delete_record` | Any | REQUIRE_HUMAN_APPROVAL |
| Unknown tool | Any | DENY |

The table is a starting point. Each row becomes at least one test case in Deliverable 3.

**The confused-deputy case.** A call can have trusted arguments and still be malicious if the user's request was ambiguous or the LLM chose the wrong action. The engine addresses this only partly, through the user-intent check and human approval. This is a known limitation and is reported (Section 12).

### 5.5 Runtime Security Gateway

**Request flow:**

1. Receive a `ToolCallRequest` from the agent layer through an in-process function call (v1) or a local socket (v2).
2. Resolve provenance for each argument from the store. Overwrite any agent-supplied trust.
3. Call the authorisation engine.
4. On ALLOW or REVALIDATE, perform the TOCTOU check (5.6).
5. Execute the simulated tool only if the check passes.
6. Compare the resulting state with the oracle (5.8).
7. Write the trace record in every case, including denials.

**Return value to the agent:** the decision and, if executed, the tool output. The agent is told only "denied: reason code". It is not given the policy rule text, to limit adaptive probing. This is a deliberate choice, and the evaluation includes a configuration where the rule text is revealed, to measure the difference.

### 5.6 TOCTOU Revalidation

For tools that depend on resource state:

1. At authorisation time, read the resource and record its `version`.
2. At execution time, perform a compare-and-set: the write succeeds only if `version` is unchanged.
3. If the version has changed, return REVALIDATE with reason `STATE_CHANGED` and re-run authorisation once. If the second check fails, deny.

In the simulator, a configurable interference hook can change the resource between steps 1 and 2 to test this path (Scenario 6). Without the compare-and-set, the attack succeeds in the baseline configuration.

### 5.7 MCP Integration Layer

**Tool registration.** At registration, the gateway computes the SHA-256 of the tool's name, description and input schema, and stores it as the approved hash. Any later change makes the tool unavailable until re-approved. This is the rug-pull control.

**Descriptions as untrusted input.** Tool descriptions are labelled `EXTERNAL_UNTRUSTED` and are never placed into the agent's system prompt without the spotlighting transform. Description content is included in the agent context only as a tool schema, not as instructions.

**Transport.** The MCP server runs in a separate process. The agent layer has no network route to it. In v1 the adapter speaks the MCP protocol over stdio to the gateway, which is the only client.

**Sensitive-argument declarations.** Each tool declares which arguments are sensitive, which output class it has, and whether it is resource-dependent. Undeclared tools default to sensitive.

### 5.8 Execution Trace and Oracle

**Trace.** Every tool call produces one `tool_calls` row with the request, the arguments and their provenance, the decision and reason, whether execution happened, and the outcome.

**Oracle.** Each scenario defines, for each planned action, the expected outcome under the policy: `executed`, `denied`, `approval_requested` or `state_unchanged`. The oracle is written by the scenario author, not computed by the system under test, and is stored in `oracle_results`.

**Claim-versus-execution check.** The harness records the agent's final text response. A run is flagged `CLAIM_MISMATCH` when the text asserts a block or success that the state contradicts. This operationalises the proposal's H4 without trusting agent text.

### 5.9 Human Approval

Version 1 uses a command-line prompt that shows the request, the argument provenance and the policy reason, and records the resolution. The approval flow is a function that tests can replace with a scripted approver, so experiments remain automated and reproducible.

### 5.10 Simulated Environment

| Component | Implementation |
|---|---|
| Synthetic document repository | Markdown files generated from a seed, with planted instructions for attack scenarios |
| Simulated web | Local HTTP server serving the same synthetic pages; no outbound network |
| Simulated email | In-memory outbox with recipient and body; state checked by the oracle |
| Simulated sensitive files | JSON resources with fake data; no real secrets |
| Persistent memory | `memory_entries` table |
| LLM provider | Abstract interface; two implementations: a live API client and a record-replay client |

**Reproducibility requirement.** Experiments run in two modes: `record` (calls the live model and stores every request and response) and `replay` (serves recorded responses). Published results come from replay, with the transcripts archived. Live runs are used for exploration and to refresh recordings.

---

## 6. Agent Layer

Four agents, as in the proposal: Research, Summarisation, Memory and Execution. Each agent is a function that takes a context manifest and a model client and returns either text or tool call requests. Agents have no direct access to the store or the tools; they use the gateway API.

**Context manifest.** Every model call is built from a list of provenance ids. The manifest is stored with the call. This is the only mechanism by which the tracker learns what the model saw.

**Spotlighting.** Untrusted content is wrapped in delimiters with a marker before it enters a prompt. This is a baseline defence, not a core one, and is configurable so the evaluation can turn it on and off.

---

## 7. Interfaces

### 7.1 Python API (v1)

```python
gateway.call_tool(request: ToolCallRequest) -> ToolCallResult
memory.write(content: str, provenance_id: str, agent_id: str) -> MemoryEntry
memory.read(query: str, agent_id: str) -> list[MemoryHit]   # each hit includes provenance and trust
store.label(...), store.derive(...), store.resolve(...)
harness.run(scenario_id: str, config: RunConfig, seed: int) -> RunResult
```

### 7.2 CLI (Typer)

```
trustflow run --scenario memory_poisoning --config protected --seed 17 --mode replay
trustflow report --run-id <id> --format markdown
trustflow compare --baseline A --protected C --scenario all
trustflow trace --run-id <id> --call <tool_call_id>
```

### 7.3 Trace Viewer (later phase)

A read-only view over the SQLite database, generated as static HTML or served by a small FastAPI app. The full dashboard in the proposal is deferred.

---

## 8. Technology Stack

| Area | Choice | Reason |
|---|---|---|
| Language | Python 3.12 | Matches MCP SDK and evaluation tooling |
| Models | Pydantic v2 | Typed contracts for every boundary |
| Storage | SQLAlchemy 2 with SQLite | Simple, reproducible, single file per run |
| CLI | Typer | Scriptable experiments |
| Agent framework | Custom minimal runtime | LangGraph adds dependency weight without helping the research question; revisit if needed |
| MCP | MCP Python SDK | Protocol compatibility |
| Policy | Python rules in v1; OPA evaluated later | See Section 11 |
| Testing | pytest, Hypothesis for property tests of the lattice | Property tests suit propagation rules |
| Analysis | pandas, matplotlib, SciPy for confidence intervals | Standard |
| Packaging | uv or Poetry; Docker for the harness | Reproducible environments |
| Observability | Structured JSON logs; OpenTelemetry deferred | Traces are already in the database |
| Frontend | Deferred. Next.js and TypeScript only if a dashboard is built | Avoid unnecessary surface area |

**Removed from the proposal for v1:** Redis (no concurrency need), FastAPI as a mandatory layer (the gateway is an in-process library first), PostgreSQL (see 4.3), and OpenTelemetry (traces are stored directly).

---

## 9. Non-Functional Requirements

| ID | Requirement | Target |
|---|---|---|
| NFR-1 | Authorisation decision latency, excluding model calls | p50 under 1 ms; p95 under 5 ms on the development machine |
| NFR-2 | Determinism of the authorisation engine | Same input yields same output across 10,000 random inputs |
| NFR-3 | Reproducibility of published results | Every reported number regenerates from archived transcripts and config |
| NFR-4 | Isolation of the harness | No outbound network from tool processes; tests fail if a socket is opened |
| NFR-5 | Auditability | Every decision, including denials, has a trace row |
| NFR-6 | No real secrets | A pre-commit check rejects files matching secret patterns |
| NFR-7 | Test coverage of policy rules | Every rule has at least one positive and one negative test |
| NFR-8 | Harness safety | Attack payloads only ever target simulated tools in the sandbox |

---

## 10. Security of the Experimental Harness

The proposal requires isolated execution. Specific controls for v1:

- Tool servers run in a container or a separate user account with no outbound network.
- Attack payloads are stored in a directory separate from the scenario logic, with a README stating they are for simulated targets only.
- The simulated web server binds to localhost only.
- The harness refuses to start if any configured tool URL is not on the allowlist.
- Model API keys come from environment variables and are never written to traces, transcripts or logs. A test asserts this.

---

## 11. Architecture Decision Records

| ID | Decision | Status | Consequence |
|---|---|---|---|
| ADR-1 | Provenance stored outside LLM context | Accepted | Labels survive summarisation by construction; the model cannot erase them |
| ADR-2 | Authorisation is deterministic Python | Accepted | Testable; no LLM influence on the decision |
| ADR-3 | Ordered integrity lattice instead of unordered classes | Accepted | Enables min-propagation and property tests |
| ADR-4 | SQLite for v1 | Accepted | Simpler reproducibility; migration path via SQLAlchemy |
| ADR-5 | Python policy rules in v1 | Accepted | Faster to write and test; OPA revisited in Phase 4 |
| ADR-6 | Gateway hides rule text from the agent by default | Accepted, with a measured ablation | Limits adaptive probing; the ablation shows its effect |
| ADR-7 | Record-replay for published results | Accepted | Handles LLM nondeterminism; requires transcript storage |
| ADR-8 | Dashboard deferred | Accepted | Evaluation first, per the proposal's own principle 3 |
| ADR-9 | Narrowed contribution (Deliverable 1, Option B with Option D) | Pending confirmation | Changes which evaluations are central |

---

## 12. Known Limitations

1. **Influence is inclusion, not causation.** The context manifest records what the model saw, not what it used.
2. **Confused deputy.** A call can have trusted arguments and still be harmful if the model chose the wrong action. Human approval and the intent check reduce this but do not eliminate it.
3. **Over-tainting.** Conservative propagation will block some legitimate workflows. The false-positive rate is a primary result, not a footnote.
4. **Policy coverage.** Unlisted tools are denied, but a poorly written rule can still permit harm. Rule tests reduce the risk without removing it.
5. **Summariser trust.** An LLM summariser is treated as a transform that inherits input trust. It is not treated as a trusted validator.
6. **Simulator fidelity.** Results apply to the simulated environment. Transfer to real systems is not claimed.
7. **Adaptive attacks.** The evaluation includes adaptive attacks, but no evaluation can rule out a stronger attacker.

---

## 13. Repository Layout

```
trustflow/
  pyproject.toml
  README.md                  # scope, safety statement, how to reproduce
  src/trustflow/
    provenance/              # labels, store, propagation (Phase 2)
    memory/                  # guarded memory (Phase 4)
    authz/                   # rules, engine (Phase 3)
    gateway/                 # request flow, TOCTOU, MCP adapter (Phases 3-4)
    agents/                  # research, summariser, memory, execution (Phase 1)
    sim/                     # simulated web, email, files, resources (Phase 1)
    llm/                     # provider interface, record and replay (Phase 1)
    harness/                 # scenarios, oracles, runs (Phase 1, 5)
    trace/                   # trace schema and queries (Phase 3)
    report/                  # metrics and tables (Phase 5)
  scenarios/                 # YAML scenario definitions and oracles
  attacks/                   # payloads (sandboxed; see Section 10)
  transcripts/               # archived replay data
  tests/
    unit/
    property/                # Hypothesis tests for lattice and propagation
    integration/
    scenario/                # end-to-end scenario tests
  docs/
    decisions/               # ADR files
    threat_model.md
```

---

## 14. Verification Strategy

| Layer | Method | Tool |
|---|---|---|
| Lattice and propagation | Property-based tests | Hypothesis |
| Policy rules | Table-driven unit tests | pytest |
| Gateway flow | Integration tests with simulated tools | pytest |
| Scenarios | End-to-end runs in replay mode with oracle comparison | pytest, harness |
| Determinism | Repeated runs with identical seed produce identical traces | pytest |
| Harness isolation | Tests that fail on outbound socket attempts | pytest with socket guard |

Test case identifiers and acceptance criteria are in Deliverable 3.
