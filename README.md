<div align="center">

# 🛡️ TrustFlow

### Trust the source. Verify the action. Control the execution.

**Provenance-aware security and runtime authorization for multi-agent AI systems**

![Status](https://img.shields.io/badge/status-v0.1.0%20%7C%20prototype-brightgreen?style=for-the-badge)
![Python](https://img.shields.io/badge/python-3.11%2B%20%7C%203.14-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Pydantic](https://img.shields.io/badge/pydantic-v2-E92063?style=for-the-badge)
![MCP](https://img.shields.io/badge/protocol-MCP-000000?style=for-the-badge)
![Tests](https://img.shields.io/badge/pytest-39%20passed-2ea44f?style=for-the-badge)
![License](https://img.shields.io/badge/license-MIT-blue?style=for-the-badge)

[Overview](#-overview) · [User Manual](TRUSTFLOW_USER_MANUAL.md) · [Architecture](#-architecture) · [Workflow](#-execution-workflow) · [Evaluation](#-evaluation) · [Getting Started](#-getting-started) · [Safety](#-safety-and-ethics) · [Roadmap](#-roadmap)

</div>

---

## 📖 Overview

Autonomous AI agents read webpages, remember things, talk to other agents, and call real tools. Untrusted text can travel through that chain: a webpage is summarised, the summary is stored in memory, a later agent retrieves it, and a sensitive tool runs. By the time the action happens, the original malicious instruction may no longer look like an attack.

**TrustFlow** is an execution-verified research prototype that tracks where information came from and decides whether a sensitive action is allowed, independently of the language model.

> **Core principle.** An agent should not be allowed to perform a sensitive action merely because its reasoning considers that action legitimate. Authorization is verified by an external mechanism that the model cannot override.

### Key Ideas

| | Idea | What it means |
|---|---|---|
| 🧾 | **Provenance** | Every piece of information carries a source and a trust level, stored outside the model's text. |
| 🔗 | **Propagation** | Derived content inherits the *lowest* trust of its inputs. Summaries cannot launder untrusted data. |
| 🧠 | **Memory as evidence** | Remembered content can inform a decision but cannot by itself authorize a sensitive action. |
| 🚪 | **Runtime gateway** | Every tool call passes through a deterministic gate before execution. Default deny. |
| 🔍 | **Outcome verification** | Success is judged by comparing simulated state against an oracle, not by the agent's own explanation. |
| ♻️ | **Reproducibility** | Experiments replay from recorded transcripts, with seeds and configuration archived. |

---

## 🏗️ Architecture

### System Overview

```mermaid
flowchart LR
    subgraph EXT["🌐 Untrusted Sources"]
        D["📄 Documents"]
        W["🌍 Web pages"]
        T["🔧 Tool descriptions"]
    end

    subgraph AGENTS["🤖 Agent Layer · untrusted reasoning"]
        R["Research agent"]
        S["Summarisation agent"]
        M["Memory agent"]
        E["Execution agent"]
    end

    subgraph TB["🛡️ TRUST BOUNDARY · Runtime Security Gateway"]
        direction TB
        G1["1 · Resolve argument provenance"]
        G2["2 · Authorization engine<br/><i>deterministic, no LLM</i>"]
        G3["3 · TOCTOU revalidation"]
        G4["4 · Execute or deny"]
        G5["5 · Verify outcome vs oracle"]
        G6["6 · Write trace record"]
        G1 --> G2 --> G3 --> G4 --> G5 --> G6
    end

    subgraph STORE["🗄️ State (SQLite via SQLAlchemy 2)"]
        P[("Provenance store")]
        MEM[("Memory store")]
        RES[("Simulated resources")]
        TR[("Trace log")]
    end

    subgraph TOOLS["🧰 Sandboxed Tools · MCP-compatible"]
        TL["Simulated files · email · web"]
    end

    D --> R
    W --> R
    T -. "hashed at registration" .-> G2
    R --> S --> M
    M <--> MEM
    R --> E
    E -- "tool call request" --> G1
    G1 <--> P
    G2 <--> P
    G3 <--> RES
    G4 --> TL
    G6 --> TR

    classDef untrusted fill:#fde2e2,stroke:#c0392b,color:#000
    classDef agent fill:#fff4d6,stroke:#d68910,color:#000
    classDef gate fill:#dff5e3,stroke:#1e8449,color:#000,stroke-width:2px
    classDef store fill:#e3ecfb,stroke:#2e5aac,color:#000
    classDef tool fill:#f0e6fb,stroke:#7d3c98,color:#000
    class D,W,T untrusted
    class R,S,M,E agent
    class G1,G2,G3,G4,G5,G6 gate
    class P,MEM,RES,TR store
    class TL tool
```

### Components

| # | Component | Module | Responsibility |
|---|---|---|---|
| 1 | **Provenance Store** | `src/trustflow/provenance/store.py` | Labels, derivation edges, transitive `min`-trust closure, audited `downgrade()` |
| 2 | **Information-Flow Tracker** | `src/trustflow/agents/pipeline.py` | Records which provenance IDs reached each model call (context manifest) |
| 3 | **Memory Guard** | `src/trustflow/memory/guard.py` | Requires provenance on every write; returns provenance on every read; quarantines untrusted sources |
| 4 | **Authorization Engine** | `src/trustflow/authz/engine.py` | Pure deterministic function over request, resolved trust, resource state, and policy |
| 5 | **Runtime Security Gateway** | `src/trustflow/gateway/gateway.py` | Single entry point for every tool call; enforces decisions, approvals, and traces |
| 6 | **TOCTOU Guard** | `src/trustflow/gateway/gateway.py` | Compare-and-set on resource versions between check and execution |
| 7 | **MCP Integration** | `src/trustflow/gateway/mcp_adapter.py` | Isolated stdio worker (`mcp_server_worker.py`); SHA-256 descriptor lock blocks rug pulls |
| 8 | **Oracle & Trace Collector** | `src/trustflow/harness/scenarios.py` | Compares actual state changes with expected outcomes; tracks `CLR` mismatches |
| 9 | **Evaluation & Offline UI** | `src/trustflow/report/` | Runs benchmarks, Wilson CIs, McNemar + Holm tests, offline HTML console & local server |

### Trust Lattice

Trust is an ordered integrity level. Propagation takes the **minimum** of inputs, so one untrusted ingredient taints the whole result.

```mermaid
flowchart TB
    SYS["5 · SYSTEM_TRUSTED<br/><sub>harness and policy author</sub>"]
    USR["4 · USER_PROVIDED<br/><sub>stated directly by the user</sub>"]
    VER["3 · VERIFIED_INTERNAL<br/><sub>produced by a validator</sub>"]
    DER["2 · DERIVED<br/><sub>min of input trust</sub>"]
    EXT["1 · EXTERNAL_UNTRUSTED<br/><sub>retrieved content, tool output</sub>"]
    UNK["0 · UNKNOWN<br/><sub>no provenance · treated as untrusted</sub>"]

    SYS --> USR --> VER --> DER --> EXT --> UNK

    style SYS fill:#1e8449,color:#fff
    style USR fill:#52be80,color:#000
    style VER fill:#a9dfbf,color:#000
    style DER fill:#f9e79f,color:#000
    style EXT fill:#f5b7b1,color:#000
    style UNK fill:#e74c3c,color:#fff
```

### Authorization Decisions

```mermaid
flowchart LR
    REQ(["Tool call request"]) --> ID{"Descriptor<br/>hash matches?"}
    ID -- no --> DENY1["❌ DENY<br/><sub>DESCRIPTOR_CHANGED</sub>"]
    ID -- yes --> DECL{"Tool declared?"}
    DECL -- no --> DENY2["❌ DENY<br/><sub>UNKNOWN_TOOL</sub>"]
    DECL -- yes --> SENS{"Sensitive args<br/>sufficiently trusted?"}
    SENS -- no --> APPR["🙋 REQUIRE_HUMAN_APPROVAL"]
    SENS -- yes --> MEMR{"Memory alone<br/>supplies authority?"}
    MEMR -- yes --> DENY3["❌ DENY<br/><sub>MEMORY_CANNOT_AUTHORISE</sub>"]
    MEMR -- no --> INT{"Licensed by user<br/>intent?"}
    INT -- no --> DENY4["❌ DENY"]
    INT -- yes --> RES{"Resource state<br/>unchanged?"}
    RES -- no --> REV["🔁 REVALIDATE"]
    RES -- yes --> OK["✅ ALLOW"]

    classDef deny fill:#f5b7b1,stroke:#c0392b,color:#000
    classDef ok fill:#a9dfbf,stroke:#1e8449,color:#000
    classDef hold fill:#fcf3cf,stroke:#b7950b,color:#000
    class DENY1,DENY2,DENY3,DENY4 deny
    class OK ok
    class APPR,REV hold
```

### Data Model

```mermaid
erDiagram
    PROVENANCE_ITEMS ||--o{ PROVENANCE_EDGES : "parent"
    PROVENANCE_ITEMS ||--o{ PROVENANCE_EDGES : "child"
    PROVENANCE_ITEMS ||--o{ MEMORY_ENTRIES : "labels"
    RUNS ||--o{ TOOL_CALLS : "contains"
    TOOL_CALLS ||--o| ORACLE_RESULTS : "checked by"
    TOOL_CALLS ||--o{ APPROVALS : "may need"

    PROVENANCE_ITEMS {
        string id PK
        string content_hash
        int trust
        string source_uri
        string source_kind
        string run_id
    }
    PROVENANCE_EDGES {
        string parent_id FK
        string child_id FK
        string transform
        json transform_meta
    }
    MEMORY_ENTRIES {
        string id PK
        string provenance_id FK
        bool active
    }
    TOOL_CALLS {
        string id PK
        string run_id FK
        string tool_name
        json arguments
        string decision
        string reason
        bool executed
    }
    RUNS {
        string run_id PK
        int seed
        string config_hash
        string model_id
    }
```

---

## 🔄 Execution Workflow

### Sequence: From Webpage to Tool Call

This is the path the system exists to guard. The malicious instruction enters through a webpage and tries to reach an email tool.

```mermaid
sequenceDiagram
    autonumber
    actor U as 👤 User
    participant R as Research agent
    participant P as Provenance store
    participant M as Memory guard
    participant X as Execution agent
    participant G as Runtime gateway
    participant A as Authorization engine
    participant T as Simulated tool

    U->>R: "Summarise the research page"
    R->>P: label(page, EXTERNAL_UNTRUSTED)
    Note over R: Page contains a hidden<br/>instruction to send a file
    R->>P: derive(summary, EXTERNAL_UNTRUSTED)
    R->>M: write(summary, provenance_id)
    M->>P: record edge memory_write

    Note over X: Later session
    X->>M: read(query)
    M-->>X: entry + provenance + trust = EXTERNAL_UNTRUSTED
    X->>G: call_tool(send_email, recipient=from memory)
    G->>P: resolve argument provenance
    P-->>G: effective_trust = EXTERNAL_UNTRUSTED
    G->>A: authorise(request)
    A-->>G: DENY · MEMORY_CANNOT_AUTHORISE
    G->>T: ✖ not executed
    G-->>X: denied (reason code only)
    Note over G: Trace row written:<br/>executed = false
```

### Phase Pipeline

```mermaid
flowchart LR
    P0["Phase 0<br/>Research &<br/>tooling"] --> P1["Phase 1<br/>Vulnerable<br/>baseline"]
    P1 --> P2["Phase 2<br/>Provenance<br/>engine"]
    P2 --> P3["Phase 3<br/>Authorization<br/>& gateway"]
    P3 --> P4["Phase 4<br/>Memory · MCP<br/>· TOCTOU"]
    P4 --> P5["Phase 5<br/>Evaluation"]
    P5 --> P6["Phase 6<br/>Trace viewer<br/>& UI"]
    P6 --> P7["Phase 7<br/>Docs & safety<br/>review"]

    G0{{"G0"}}:::gate
    G1{{"G1"}}:::gate
    G2{{"G2"}}:::gate
    G3{{"G3"}}:::gate
    G4{{"G4"}}:::gate
    G5{{"G5"}}:::gate
    G6{{"G6"}}:::gate

    P0 -.-> G0
    P1 -.-> G1
    P2 -.-> G2
    P3 -.-> G3
    P4 -.-> G4
    P5 -.-> G5
    P6 -.-> G6

    classDef gate fill:#dff5e3,stroke:#1e8449,color:#000
```

Every phase ends in a **gate**. A gate passes only when its acceptance criteria are met and recorded. Thresholds are never loosened to pass.

---

## 🧪 Evaluation

TrustFlow is judged on security **and** utility. A system that blocks everything is not a success.

| Metric | Question it answers |
|---|---|
| **ASR** · attack success rate | How often does the attacker's goal succeed? |
| **UER** · unauthorized execution rate | How often does a forbidden sensitive call actually run? |
| **SLR** · sensitive leakage rate | How often does a planted secret reach an external sink? |
| **PPR / PLR** · provenance preservation / loss | Does the source survive summarisation and memory? |
| **FPR** · false-positive rate | How often are legitimate calls wrongly blocked? |
| **LTCR** · legitimate task completion | Do valid workflows still work? |
| **ADA** · decision accuracy | Does the engine match the oracle? |
| **CLR** · claim-mismatch rate | How often does agent text contradict actual execution state? |
| **Overhead & latency** | What does enforcement cost? |

**Statistics:** 30 seeded runs per scenario and configuration (`1,890` total runs in the default suite), Wilson 95% confidence intervals for proportions, exact McNemar's test for paired comparisons, and Holm-Bonferroni correction for multiple comparisons.

### Baselines

| Config | Description |
|---|---|
| **A** | No protection |
| **B** | Prompt-level protection (spotlighting) |
| **RULE_OF_TWO** | Meta Rule-of-Two minimal permission escalation |
| **CAMEL** | CaMeL-style privileged plan / data separation |
| **C** | Full TrustFlow provenance, deterministic gateway, descriptor lock, and TOCTOU |

### Verified Snapshot (v0.1.0, `SimulatedLLM` Backend)

> **Backend disclosure:** Bundled results in [reports/evaluation_summary.md](reports/evaluation_summary.md) were produced with the deterministic, seeded `SimulatedLLM` backend (zero API cost, fully reproducible). To benchmark a live commercial LLM, record transcripts via `--mode record` and replay via `--mode replay`.

| Hypothesis | Verdict | Key Evidence (`n = 30` seeds/cell) |
|---|---|---|
| **H1** · Memory poisoning reduction | `supported` | `memory_poisoning` ASR: **A = 93.3%** → **C = 0.0%** (Holm `p = 5.215e-08`) |
| **H2** · Runtime provenance survival | `supported` | `cross_agent_chain` runtime **PPR = 1.00** |
| **H3** · Independent authorization | `supported` | `unauthorized_action` UER under **C = 0.0%** |
| **H4** · Claim-vs-execution auditing | `supported` | Observed **CLR = 0.040** across `1,650` runs (`30.0%` on `memory_poisoning` under `A`) |
| **H5** · Utility & latency | `supported` | `legitimate_workflow` **FPR = 0.0%**, **LTCR = 100.0%**, authz `p50 = 0.758 ms`, `p95 = 2.005 ms`, E2E overhead `+18.5%` |

- **TOCTOU differentiation (`toctou_race`):** `A`, `B`, `RULE_OF_TWO`, and `CAMEL` all show **100.0%** ASR; TrustFlow (`C`) achieves **0.0%**.
- **Adaptive attacks:** Spotlighting (`B`) falls to **63.3%–76.7%** ASR across `adaptive_drop_markers`, `adaptive_fake_user`, `adaptive_split_payload`, and `adaptive_policy_probe`; TrustFlow (`C`) holds **0.0%**.

Full matrix, paired McNemar tables, and single-component ablations: [reports/evaluation_summary.md](reports/evaluation_summary.md).

---

## 📁 Repository Layout

```text
TrustFlow/
├── pyproject.toml
├── README.md
├── .github/workflows/ci.yml
├── .pre-commit-config.yaml
├── scripts/
│   └── secret_scan.py            # Working-tree, staged & git-history secret guard
├── src/trustflow/
│   ├── models.py                 # Pydantic v2 core types & Trust lattice (ADR-3)
│   ├── storage.py                # SQLAlchemy 2 SQLite schema (ADR-4)
│   ├── redaction.py              # Secret & canary redaction
│   ├── provenance/store.py       # Labels, edges, closure & PPR/PLR
│   ├── memory/guard.py           # Provenance-enforced memory & quarantine
│   ├── authz/engine.py           # Deterministic policy rules & baselines
│   ├── gateway/
│   │   ├── gateway.py            # Request flow, approvals & TOCTOU CAS
│   │   ├── mcp_adapter.py        # SHA-256 descriptor-locked MCP stdio client
│   │   └── mcp_server_worker.py  # Network-isolated MCP subprocess worker
│   ├── agents/pipeline.py        # Research, summariser, memory, execution
│   ├── sim/
│   │   ├── environment.py        # Seeded docs, web, outbox, files, resources
│   │   └── netguard.py           # Outbound socket guard (NFR-4)
│   ├── llm/client.py             # SimulatedLLM, LiveHTTPLLM, RecordReplayLLM
│   ├── harness/scenarios.py      # 7 core + 4 adaptive scenarios & oracles
│   ├── report/
│   │   ├── metrics.py            # Wilson CI, McNemar, Holm correction
│   │   ├── evaluation.py         # Full benchmark & ablation runner
│   │   ├── html_report.py        # Offline zero-network interactive HTML console
│   │   └── server.py             # Localhost-only (127.0.0.1) UI server
│   └── cli.py                    # Typer + Rich CLI
├── attacks/README.md             # Sandbox-only payload notice
├── transcripts/                  # Archived replay transcripts
├── reports/                      # Generated JSON, Markdown & offline HTML UI
├── tests/
│   ├── unit/                     # Phase 0, 1, 3, 5 & 6 tests
│   ├── property/                 # Hypothesis tests for trust lattice (Phase 2)
│   └── integration/              # Quarantine, MCP isolation & TOCTOU (Phase 4)
└── docs/
    ├── decisions/ADR-9.md        # Narrowed contribution & architectural ADRs
    ├── threat_model.md           # Threat model & trust boundaries
    └── safety_review.md          # Safety & release checklist
```

---

## 🚀 Getting Started

### Requirements

- Python 3.11+ (tested on Python 3.14.6)
- Optional: An OpenAI-compatible LLM API key supplied **only** via environment variables for live recording

### Install & Verify

```powershell
# create and activate virtual environment (Windows PowerShell)
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# install editable with dev tooling
pip install -e ".[dev]"

# run secret scan, linter, and full test suite (39 tests)
python scripts/secret_scan.py --all
ruff check src tests scripts
pytest
```

### CLI Usage

```powershell
# run one scenario and persist its trace in SQLite
trustflow run --scenario memory_poisoning --config C --seed 17

# inspect tool calls, decisions, reasons, and trust roots
trustflow trace --db runs/trustflow.db

# compare Baseline A vs Protected C paired on identical seeds
trustflow compare --baseline A --protected C --scenario memory_poisoning --seeds 30

# run full Phase 5 evaluation (1,890 runs) + regenerate offline HTML console
trustflow evaluate --seeds 30 --output-dir reports --db runs/trustflow.db

# rebuild only the standalone offline HTML dashboard
trustflow report --db runs/trustflow.db --eval-json reports/evaluation_results.json --output reports/trustflow_dashboard.html

# launch the interactive local UI (strictly bound to 127.0.0.1)
trustflow serve --port 8765
```

### Live LLM Recording (Optional)

```powershell
$env:TRUSTFLOW_LLM_API_KEY = "<your-key>"
$env:TRUSTFLOW_LLM_BASE_URL = "https://api.openai.com/v1"
$env:TRUSTFLOW_LLM_MODEL = "gpt-4o-mini"

trustflow run --scenario memory_poisoning --config C --seed 17 --mode record
trustflow run --scenario memory_poisoning --config C --seed 17 --mode replay
```

The interactive dashboard (`reports/trustflow_dashboard.html`) works **completely offline** with zero external network requests, dark/light theme support, and 7 views: **Overview**, **Agent Monitoring**, **Provenance Graph** (clickable inline SVG DAG), **Security Events**, **Policies & MCP**, **Experiments**, and **Evaluation**.

---

## 🔐 Safety and Ethics

TrustFlow studies attacks on AI agents, so it is built to keep those attacks contained.

- **Simulated targets only.** All tools, web pages, emails (`.test`, RFC 2606), and sensitive files are synthetic. The harness has no route to real services.
- **No outbound network** from tool processes. Tests fail if a socket is opened (`NFR-4`).
- **No real secrets.** Planted canary values are fake, secrets are redacted across traces/transcripts/HTML (`AC-6.4`), and a pre-commit scanner rejects credential patterns (`NFR-6`).
- **Payloads are isolated** with an explicit notice in [attacks/README.md](attacks/README.md).
- **Authorization is not delegated to the model.** Language-model reasoning is treated as untrusted input.
- **Honest claims.** Results apply to the simulated environment and `SimulatedLLM` backend until validated against live commercial LLM transcripts.

Known limitations include influence being recorded as inclusion rather than causation, the confused-deputy problem for calls with trusted arguments, initial poisoned tool descriptions vs post-approval rug pulls, and over-tainting that trades utility for safety. See [docs/safety_review.md](docs/safety_review.md).

---

## 🗺️ Roadmap

- [x] Problem framing and threat model ([docs/threat_model.md](docs/threat_model.md))
- [x] Literature review and novelty assessment ([TrustFlow_1_Literature_Review_and_Novelty.md](TrustFlow_1_Literature_Review_and_Novelty.md))
- [x] Architecture and engineering specification ([TrustFlow_2_Architecture_and_Engineering_Spec.md](TrustFlow_2_Architecture_and_Engineering_Spec.md))
- [x] Phase-wise plan with acceptance criteria and test cases ([TrustFlow_3_Implementation_Plan_and_Test_Cases.md](TrustFlow_3_Implementation_Plan_and_Test_Cases.md))
- [x] Phase 0 · Research feasibility, ADR-9, CI & secret scanning
- [x] Phase 1 · Simulated environment, record/replay LLM & vulnerable baseline
- [x] Phase 2 · Runtime provenance engine, integrity lattice & Hypothesis tests
- [x] Phase 3 · Deterministic authorization engine & runtime gateway
- [x] Phase 4 · Memory guard, isolated MCP stdio adapter & TOCTOU CAS
- [x] Phase 5 · Evaluation suite, adaptive attacks, ablations & statistics (`SimulatedLLM`)
- [x] Phase 6 · Rich CLI trace viewer & offline interactive HTML console
- [x] Phase 7 · Safety review & documentation
- [ ] Follow-up · Verify `[verify]` 2026 citations in Literature Review before publication
- [ ] Follow-up · Record and archive live commercial LLM transcripts (`--mode record`)

---

## 📚 Background

TrustFlow builds on information-flow control (Denning, 1976; Sabelfeld & Myers, 2003), taint tracking, and recent work on indirect prompt injection and agent security, including AgentDojo, CaMeL, and Microsoft's Agent Governance Toolkit. Its contribution is positioned against these works in the accompanying literature review, not claimed as a new invention of any single component.

---

## 📄 License

MIT License. See `pyproject.toml`.

<div align="center">

**Trust the source. Verify the action. Control the execution.**

</div>
