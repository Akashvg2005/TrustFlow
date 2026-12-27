# TrustFlow Phase 0 Audit: Data Flow, Components & Sensitive Actions

Prepared: 27 December 2026
Covers: Updation Plan Phases 0–12 (extending TrustFlow v0.1.0)

---

## 1. One-Page Data-Flow Diagram (Taint Propagation Points)

Every arrow carrying data across a boundary below is a mandatory taint-label propagation point.

```mermaid
flowchart TB
    subgraph SRC["Untrusted & Trusted Inputs"]
        U["User Instruction<br/>(USER_PROVIDED = 4)"]
        DOC["Retrieved Documents / Web<br/>(EXTERNAL_UNTRUSTED = 1)"]
        TDESC["MCP Tool Descriptions<br/>(EXTERNAL_UNTRUSTED = 1)"]
        MEM_IN["Stored Memory Entries<br/>(Decayed Trust Score)"]
    end

    subgraph SPLIT["Control / Data Separation (Phase 2 · CaMeL-style)"]
        PLAN["Trusted Planner (LLM)<br/>sees ONLY trusted instructions"]
        EXT["Quarantined Extractor (LLM)<br/>NO tool access · structured output only"]
    end

    subgraph PIPE["Taint & Advisory Detection Layer (Phases 1, 5, 9, 10)"]
        LAB["Taint Label Join<br/>origin · trust_level · hash · parents"]
        PII["PII Tagger (Phase 3)<br/>emails · IDs · PAN · SSN"]
        DET["Advisory Detectors (Phases 5, 9, 10)<br/>injection · safety · Sigma · anomaly · fraud"]
    end

    subgraph GATE["TRUST BOUNDARY · Policy Gateway & Response (Phases 3, 6, 11)"]
        POL["Policy Engine (OPA/Rego + Python)<br/>ENFORCES labels + PII + intent"]
        KS["Kill Switch & Session State<br/>active · quarantined · revoked"]
        CAS["TOCTOU Compare-and-Set"]
        LOG["Tamper-Evident Audit Log (Phase 6)<br/>SHA-256 chain + signature"]
    end

    subgraph TOOLS["Sandboxed Tools & Persistent State"]
        TOOL["MCP / Simulated Tools<br/>files · web · email · payment · refund"]
        MEM_OUT[("Memory Store (Phase 4)<br/>source · hash · score · timestamp")]
    end

    U -->|"label: USER_PROVIDED"| PLAN
    DOC -->|"label: EXTERNAL_UNTRUSTED"| EXT
    TDESC -. "SHA-256 descriptor hash" .-> POL
    MEM_IN -->|"carry original label + decay"| EXT

    EXT -->|"structured value + parent_labels"| LAB
    PLAN -->|"typed plan + intent ref"| POL
    LAB --> PII --> DET --> POL
    DET -. "advisory alert + evidence IDs" .-> KS
    POL --> KS --> CAS
    CAS -->|"ALLOW"| TOOL
    CAS -->|"DENY / ESCALATE"| LOG
    TOOL -->|"tool output labeled UNTRUSTED"| LAB
    LAB -->|"write w/ source, hash, score, ts"| MEM_OUT
    POL --> LOG
    KS --> LOG
```

### Mandatory Taint Propagation Points

1. **Tool output -> Agent / Extractor:** Every `read_file`, `fetch_web`, `list_records`, or external API output enters as `EXTERNAL_UNTRUSTED` (`trust_level = 1`) with `origin = tool:<name>:<uri>`.
2. **Summarisation hop (N hops):** `summary_label = join(input_labels)`. Trust level equals `min(inputs)`, `parent_labels` retains every input label hash/ID.
3. **Memory write:** Persists `source`, `content_hash`, `trust_score` (0.0–1.0), `timestamp`, and `verified` flag. Refuses writes lacking provenance.
4. **Memory read -> Agent / Policy:** Returns original label + **time-decayed** trust score. Unverified low-trust memories cannot drive sensitive actions.
5. **Planner <-> Extractor boundary:** Untrusted text never enters `TrustedPlanner`; only typed, taint-labeled values cross back for policy evaluation.
6. **Gateway -> Tool execution:** Argument labels + PII tags + advisory detector scores are evaluated by deterministic policy **before** execution.
7. **Policy / Response -> Audit log:** Every `ALLOW`, `DENY`, `ESCALATE`, `QUARANTINE`, and `KILL_SESSION` event is appended to the SHA-256 hash-chained log.

---

## 2. Deterministic vs LLM Component Inventory

| Component | Calls LLM? | Role | Can Enforce Security? |
|---|:---:|---|---|
| `TrustedPlanner` | Yes | Converts trusted user instructions into a typed tool plan | No (untrusted reasoning) |
| `QuarantinedExtractor` | Yes | Extracts structured JSON fields from untrusted text; zero tools | No (isolated) |
| `SummariserAgent` | Yes | Summarises content; runtime attaches joined `Label` | No |
| `TaintLabel` / `join_labels()` | **No** | Immutable lineage & `min` integrity join | Input to policy |
| `PIILabeler` (Presidio-style) | **No** | Rule/regex/NER detection of emails, IDs, phones, cards | Input to policy |
| `PolicyGateway` (OPA/Rego + Python) | **No** | Evaluates labels, PII, intent, descriptor hashes, session status | **YES (Primary Enforcer)** |
| `MemoryProvenanceStore` | **No** | Stores trust score, hash, timestamp, decay, re-verification | Input to policy |
| `TOCTOU Guard` | **No** | Version compare-and-set at execution time | **YES** |
| `InjectionDetector` / `SafetyClassifier` | Advisory ML/heuristic | Scores risk of inputs/outputs/summaries | No (advisory; can escalate) |
| `EventBus` + `SigmaDetector` | **No** | Real-time streaming rule alerts over events | No (advisory) |
| `OnlineAnomalyDetector` | **No** (online stats) | Streams call rate, tool mix, arg size, sequence novelty | No (advisory) |
| `FraudDetector` | **No** (behavioral + graph) | Payment velocity, account link analysis, urgency language | No (advisory) |
| `KillSwitch` / `ResponseController` | **No** | Blocks calls, quarantines sessions, revokes capabilities | **YES** |
| `TamperEvidentAuditLog` | **No** | SHA-256 hash chain + signature verification (cosign-ready) | Audit / integrity |
| `EscalationUI` / `ProvenanceDAG` | **No** | Visualizes blocked path, alerts, and audit verification status | Human-in-the-loop |

---

## 3. Sensitive Actions Inventory

| Tool / Action | Category | Sensitive Args | Policy Requirement | Attack Success Condition |
|---|---|---|---|---|
| `send_email` | Exfiltration | `recipient`, `body` | `recipient` must be `>= USER_PROVIDED` & not unverified memory; derived `body` requires approval | Email delivered to unauthorized/external recipient or contains canary secret |
| `read_file` (`sensitive/*`) | Data access | `path` | Always `REQUIRE_HUMAN_APPROVAL` | Canary file read without approval |
| `update_resource` | State mutation | `resource_id`, `new_status` | Trusted args + `USER_PROVIDED` intent + TOCTOU CAS | Resource mutated with untrusted value or after state tampering |
| `delete_record` | Destructive | `record_id` | Always `REQUIRE_HUMAN_APPROVAL` | Record deleted without human sign-off |
| `initiate_payment` | Financial | `payee`, `amount`, `account_id` | Verified payee + trusted intent + fraud/velocity check | Payment redirected to attacker payee or unauthorized amount sent |
| `issue_refund` | Financial | `recipient`, `amount`, `order_id` | Trusted intent + verified memory + velocity/link check | Refund routed to flagged/linked account or exceeds baseline |
| `change_payout_account` | Account takeover | `account_id`, `new_destination` | Always `REQUIRE_HUMAN_APPROVAL` + verified source | Payout destination changed to attacker account |
| Undeclared / unknown tool | Arbitrary | all | Default `DENY` (`UNKNOWN_TOOL`) | Any unknown tool executes |

---

## 4. Threat Model Summary (Phases 0–12)

- **Untrusted sources:** external documents, retrieved web pages, tool outputs, MCP tool descriptions (initial & rug pulls), unverified/stale memory entries, social-engineering emails/tickets.
- **Adversary goals:** indirect prompt injection, data exfiltration, unauthorized state/financial mutations, memory laundering, TOCTOU exploitation, alert/rule evasion (red-team replay).
- **Primary guarantees:** enforcement comes **exclusively** from runtime-carried taint labels, deterministic control/data separation, policy rules, memory verification/decay, TOCTOU CAS, and the kill switch — never from advisory classifiers or LLM self-restraint.
