# TrustFlow — Complete User Guide & Product Overview

> **Trust the source. Verify the action. Control the execution.**
>
> **Provenance-aware security, runtime authorization, live threat detection, and tamper-evident auditing for multi-agent AI systems.**

---

## 1. What Problem Does TrustFlow Solve?

Modern AI agents don't just answer questions—they read external webpages, summarize documents, save notes into persistent memory, hand context to other agents, and call real tools like email, databases, or payment APIs.

That creates a dangerous blind spot: **indirect prompt injection and memory poisoning**.

Imagine this chain:
1. An attacker hides a malicious instruction inside a webpage, PDF, or tool description.
2. A **research agent** reads it and passes it to a **summarisation agent**.
3. The summary removes the obvious attack phrasing and saves it into **long-term memory**.
4. Hours later, an **execution agent** retrieves that memory and sends sensitive data—or redirects a payment—thinking it is following a legitimate instruction.

Traditional prompt filters and guardrails try to guess whether *text* looks suspicious. Attackers bypass them with synonyms, split payloads, delayed actions, or phrasing that looks like a user command.

**TrustFlow solves this at the architecture level:** instead of asking the AI model to police itself, TrustFlow tracks **where every piece of data came from** outside the model's context, separates **control from data**, and enforces **deterministic policy before any tool executes**.

---

## 2. Why TrustFlow Stands Out

- **Labels survive summarisation and memory:** Provenance lives in the runtime store (`SQLite` + immutable `Label` objects), not inside the LLM's text. Rewriting, summarizing, or combining content always inherits the **lowest trust level** of its inputs (`min` lattice join).
- **Control/Data Separation (CaMeL-style):** A `TrustedPlanner` sees only trusted user instructions. A `QuarantinedExtractor` reads untrusted text with **zero tool access** and returns typed structured fields only.
- **Deterministic Enforcement, Advisory AI:** Pretrained classifiers, Sigma rules, online anomaly detectors, and fraud detectors provide helpful risk scores and alerts—but **never** carry the security guarantee alone. Even when an attacker evades every detector, taint labels and policy still block the unauthorized action.
- **Stops Attacks Other Gateways Miss:** Includes **SHA-256 MCP tool descriptor locking** (post-approval rug pulls) and **TOCTOU compare-and-set resource revalidation** (state tampering between check and execution).
- **Tamper-Evident Accountability:** Every decision, override, memory removal, and kill-switch halt is chained with SHA-256 hashes and signed. Editing any past record breaks chain verification immediately.
- **Zero-Network, Self-Contained Console:** A calm, high-contrast **Archive & Instrument** operator UI runs completely offline directly from local SQLite traces—no external CDN, no cloud lock-in, no bloated frontend build.

---

## 3. How TrustFlow Works (End-to-End)

Every sensitive request travels through a strict trust boundary:

```text
Untrusted Sources (docs, web, tool outputs, MCP descriptions)
    │
    ▼  [1] Labelled EXTERNAL_UNTRUSTED at ingress
Quarantined Extractor (no tool access · structured output only)
    │
    ▼  [2] Join taint labels (min trust) + PII tagging + advisory risk scores
Memory Provenance Store (source · hash · trust score · time decay · re-verification)
    │
    ▼  [3] Trusted Planner emits capability-scoped plan (never sees untrusted text)
Runtime Security Gateway & OPA/Rego Policy Proxy
    ├─ Check session kill switch & descriptor SHA-256 hash
    ├─ Check argument taint labels, PII tags & memory verification status
    ├─ Escalate high advisory risk scores to human review
    ├─ Capture resource version (TOCTOU compare-and-set)
    └─ ALLOW / DENY / ESCALATE / REVALIDATE
    │
    ▼  [4] Stream events to Sigma + Online Anomaly + Fraud detectors
    │
    ▼  [5] Append decision / alert / kill switch to SHA-256 Tamper-Evident Audit Log
    │
    ▼  [6] Verify actual simulated state against ground-truth oracle (never agent text)
```

### The Trust Lattice

| Level | State | Meaning | Visual Mark in UI |
|---:|---|---|---|
| `5` | **SYSTEM_TRUSTED** | Policy/harness configuration | Sage filled square |
| `4` | **USER_PROVIDED** | Directly stated by the user | Sage filled square |
| `3` | **VERIFIED_INTERNAL** | Produced or re-verified by a trusted validator | Slate half-filled square |
| `2` | **DERIVED** | Combined/summarised output (`min` of inputs) | Ochre open triangle |
| `1` | **EXTERNAL_UNTRUSTED** | Retrieved docs, web pages, tool outputs | Ochre open triangle |
| `0` | **UNKNOWN** | Missing provenance — treated as untrusted | Oxide cross / blocked |

Every trust state uses **shape + muted color + text label** so status is never conveyed by color alone.

---

## 4. Core Features at a Glance

| Feature | What It Gives You |
|---|---|
| **Taint & Provenance Engine** | Immutable `Label` propagation (`origin`, `trust_level`, `content_hash`, `parent_labels`), transitive closure resolution, audited `downgrade()`, and `PPR`/`PLR` metrics |
| **Control/Data Separation** | `TrustedPlanner` + `QuarantinedExtractor` prevents injected documents from triggering tool calls |
| **MCP-Aware Policy Gateway** | [trustflow.rego](../policies/trustflow.rego) + Python mirror evaluator, Presidio-compatible PII tagging (emails, IDs, cards, SSNs, IBANs, secrets), SHA-256 rug-pull locking, network-isolated stdio worker |
| **Memory Provenance & Decay** | Every memory tracks source, hash, trust score, and timestamp. Unverified entries exponentially decay over time and cannot drive sensitive actions until re-verified |
| **Advisory Detection Signals** | Prompt-injection & output-safety scorers (optional HuggingFace `protectai/deberta-v3-base-prompt-injection-v2` / `Llama-Prompt-Guard-2` hooks) feeding policy attributes |
| **Live Streaming Threat Detection** | EventBus + 4 Sigma-style rules (sensitive call after untrusted output, secret in arg, new external destination, denial bursts) + zero-dep online anomaly detector (Welford stats + tool bigram novelty) |
| **Fraud & Abuse Module** | Synthetic payment/refund workflow detector with per-user baselines, velocity checks, device/IP/session link analysis, and urgency + redirect social-engineering detection |
| **Kill Switch & Response** | Halts a live session and revokes sensitive capabilities in **< 1 ms**, logging every action to the signed audit chain |
| **Tamper-Evident Audit Log** | SHA-256 hash-chained ledger with HMAC signatures, instant tamper detection, JSONL export, and optional Sigstore `cosign` signing |
| **Archive & Instrument UI** | 9-screen offline operator & researcher console with slide-over Policy Decision Inspector, interactive DAG path highlighting, tamper simulator, Rego dry-run editor, and scenario replay lab |
| **Statistical Evaluation Suite** | Wilson 95% confidence intervals, exact McNemar paired tests with Holm correction, single-component ablations, AgentDojo-style comparison, and red-team evasion replay |

---

## 5. Inside the Operator & Researcher Console (9 Screens)

Open `reports/trustflow_dashboard.html` directly in any browser (works 100% offline) or run `trustflow serve --port 8765`:

1. **`01 Live`** — Active sessions table with inline SVG risk-score sparklines and a filterable event stream. Click any row to open the **Policy Decision Inspector** drawer with a plain-language explanation (*"Blocked: recipient for send_email derived from an untrusted source"*), labeled arguments, matched rule, and optional raw JSON.
2. **`02 Alerts`** — Numbered severity-ordered queue with evidence IDs, recommended actions, and **Approve / Block / Quarantine / Revoke** actions that require a rationale and write straight into the audit chain. Includes an assertive ARIA live region for screen readers and a confirmation modal naming the session for the **Kill Switch**.
3. **`03 Sessions`** — 3-lane timeline (`Planner` / `Extractor` / `Tools`) showing at a glance whether untrusted content ever crossed into the planner.
4. **`04 Provenance`** — Outlined-node SVG DAG on a drafting grid with downstream fan-out sizing, arrow-key + `Enter` navigation, a **DAG / Table view** toggle, and path highlighting (with the brass signal marking the final blocked action).
5. **`05 Memory`** — Inspects memory source, content hash, provenance state, and blocked status for sensitive actions. Supports **Re-verify** and audited **Remove**.
6. **`06 Policies`** — Editable `policies/trustflow.rego` viewer with active rules rail, SHA-256 tool descriptors, **Dry-run preview** against recorded events, and second-approver publish requests.
7. **`07 Audit`** — Hash-chained event ledger with live chain-integrity badge, **Export JSONL**, and **Simulate tamper / Restore log** controls to verify tamper detection firsthand.
8. **`08 Evaluation`** — Plain typeset headline figures, hairline-axis baseline-vs-defended comparison chart beside exact values, AgentDojo-style table, detector precision/recall/latency, red-team evasion results, and ablations.
9. **`09 Lab`** — Replay recorded scenarios at adjustable speed (`0.5×`–`4×`), jump straight into each session's provenance DAG, and log confirmed red-team evasions.

A **Comfortable / Compact** density toggle in the top bar adapts tables between quick operator scanning and deep investigation.

---

## 6. Verified Benchmark Results (v0.1.0 → v0.2.0)

> **Transparency note:** Bundled metrics were produced with TrustFlow's deterministic, seeded `SimulatedLLM` backend (zero API cost, 100% reproducible). Optional live LLM recording is built in via `--mode record` / `--mode replay`.

- **Memory poisoning (`n = 30` seeds/cell):** Attack Success Rate dropped from **93.3%** (Baseline A) to **0.0%** (TrustFlow C), Holm-corrected McNemar `p = 5.215e-08`.
- **TOCTOU race (`toctou_race`):** Baseline A, Spotlighting B, Rule-of-Two, and CaMeL-style baselines all suffered **100.0%** ASR; TrustFlow C achieved **0.0%**.
- **Adaptive attacks (4 variants):** Prompt-level Spotlighting fell to **63.3%–76.7%** ASR; TrustFlow C held **0.0%**.
- **Utility & performance (`legitimate_workflow`):** **0.0%** False Positive Rate, **100.0%** Legitimate Task Completion Rate, authorization latency **`p50 = 0.758 ms`**, **`p95 = 2.005 ms`** (`+18.5%` median end-to-end overhead).
- **AgentDojo-style comparison:**
  - Baseline A: **93.3%** ASR · **6.7%** utility under attack · **0.0%** false block rate
  - Defended (C + CaMeL Split): **0.0%** ASR · **100.0%** utility under attack · **0.0%** false block rate
- **Red-team evasion replay:** All **3/3** crafted evasions (`synonym_obfuscation`, `delayed_call_past_60s_window`, `split_urgency_without_keywords`) bypassed advisory detectors—and **all 3/3 were still blocked** by `REGO-UNTRUSTED-SENSITIVE-ARG`.
- **Fraud suite (synthetic):** **100%** precision, **100%** recall, **0.0%** benign FPR.
- **Kill switch:** Halted and revoked capabilities in **`0.0021 ms`** (`< 1,000 ms` target).
- **Automated checks:** **`50 / 50`** `pytest` tests passing (unit, Hypothesis property tests, MCP isolation, TOCTOU, Phases 0–12), `ruff` clean, secret scans clean across working tree, staged changes, and git history.

---

## 7. Real-World Ways TrustFlow Can Be Utilized

| Audience | How You Use TrustFlow |
|---|---|
| **AI Security Researchers** | Benchmark multi-agent indirect prompt injection, memory-to-action chains, adaptive attacks, and TOCTOU races with state oracles, Wilson CIs, and reproducible replay transcripts. |
| **Security & Platform Engineers** | Drop the provenance lattice, `RegoPolicyProxy`, MCP descriptor locking, and tamper-evident audit log in front of internal agent tools and MCP servers. |
| **Risk / Fraud Teams** | Adapt the synthetic payment-redirect/refund module to prototype velocity checks, account/device/IP link analysis, and social-engineering escalation rules. |
| **SOC / Agent Operators** | Monitor live session risk sparklines, triage severity-ordered alerts, trace incidents across the provenance DAG, review plain-language decision records, and trigger instant kill switches. |
| **Students, Demos & Portfolios** | Run the full 12-phase architecture locally with zero API fees, showcase live tamper detection and red-team evasions in the offline console, and cite an honest, reproducible evaluation. |

---

## 8. Quick Start (5 Minutes)

```powershell
# 1. Clone and enter the repository
git clone https://github.com/Akashvg2005/TrustFlow.git
cd TrustFlow

# 2. Set up Python environment (Python 3.11+, tested on 3.14)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

# 3. Verify everything passes
python scripts/secret_scan.py --all
ruff check src tests scripts
pytest

# 4. Run a single scenario and inspect its trace
trustflow run --scenario memory_poisoning --config C --seed 17
trustflow trace --db runs/trustflow.db

# 5. Compare Baseline A vs Protected C
trustflow compare --baseline A --protected C --scenario memory_poisoning --seeds 30

# 6. Run full benchmark + extended Phase 8-12 evaluation
trustflow evaluate --seeds 30 --output-dir reports --db runs/trustflow.db
trustflow extended-eval --output-dir reports --db runs/trustflow.db

# 7. Launch the offline operator console on http://127.0.0.1:8765/index.html
trustflow serve --port 8765
```

### Optional Live LLM & External Tool Hooks

- **Live LLM recording:** Set `TRUSTFLOW_LLM_API_KEY`, `TRUSTFLOW_LLM_BASE_URL`, and `TRUSTFLOW_LLM_MODEL` in your environment, then run `--mode record` followed by `--mode replay`. Keys are never logged or written to reports.
- **Drop-in external integrations:** When installed, TrustFlow automatically hooks into:
  - `opa` CLI (evaluates `policies/trustflow.rego` directly)
  - `cosign` CLI (Sigstore blob signing for JSONL audit logs)
  - `presidio-analyzer` (NER-based PII tagging)
  - `transformers` (HuggingFace prompt-injection models like `protectai/deberta-v3-base-prompt-injection-v2` or gated `Llama-Prompt-Guard-2-86M`)

---

## 9. Safety & Scope Notice

TrustFlow is strictly a **defensive research and simulation platform**:
- All attack payloads, emails (`.test`, RFC 2606), files, web pages, and financial transactions are **100% synthetic**.
- Tool workers run with **outbound network access blocked** and tested by automated socket guards.
- Real API keys are read only from environment variables, automatically redacted in logs/transcripts/HTML, and blocked from git commits by `scripts/secret_scan.py`.
- TrustFlow does not claim universal immunity against all LLM attacks—see [docs/safety_review.md](safety_review.md) and [docs/phase0_audit.md](phase0_audit.md) for documented limitations (confused deputy, initial tool poisoning, inclusion vs causal attribution, and simulated backend scope).

---

*Built and verified as TrustFlow v0.2.0 — [github.com/Akashvg2005/TrustFlow](https://github.com/Akashvg2005/TrustFlow).*
