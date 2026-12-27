# TrustFlow: Deliverable 1, Literature Review and Novelty Assessment

Prepared: 27 December 2026
Source: TrustFlow project proposal (uploaded document)

**Verification note.** This review combines foundational work I know well with a limited set of searches run for this date. Items marked **[verify]** were identified from search metadata (title and arXiv ID, sometimes without confirmed authors or venue). Confirm authors, venue and content before citing anything. The field is moving quickly, and this is a starting map, not an exhaustive survey.

---

## 1. Summary Verdict

TrustFlow addresses a real and current problem: untrusted information can cross agent boundaries through summaries, memory and tool calls, and then influence sensitive actions. The proposal's framing is sound.

The novelty picture is less favourable. As currently written, each of TrustFlow's five components has published or open-source counterparts, and the proposal's most distinctive claim, that provenance survives summarisation and persistent memory, is one of the most active research topics in 2026. Several papers from the past year state this claim explicitly.

**Recommendation:** do not present TrustFlow as a general provenance-plus-authorization platform. Narrow it to one measurable contribution (Section 6). The narrowed version is publishable as a benchmark or measurement study and is achievable for one developer. The broad version is not.

---

## 2. Problem Framing

Prompt injection divides into two families. Direct injection comes from the user (Perez and Ribeiro, 2022). Indirect injection arrives through content the agent retrieves: webpages, emails, documents and tool outputs (Greshake et al., 2023). OWASP's Top 10 for LLM Applications lists prompt injection first and excessive agency as a separate risk (OWASP GenAI Security Project, 2025).

A line of 2025–2026 work argues that indirect injection is best understood as an information-flow problem, not a text-filtering problem. The question becomes whether untrusted data influenced a sensitive operation, and by what path (Costa et al., 2025; Debenedetti et al., 2025). TrustFlow's core intuition belongs to this framing. Its distinctive addition is the extension of that framing to persistent memory and cross-agent summarisation.

Two additional points shape the review:

- **Defences are often evaluated statically.** Nasr et al. (2025), "The Attacker Moves Second" (arXiv:2510.09023), showed that many published defences fail under adaptive attacks. Any TrustFlow evaluation must include adaptive attackers, or its results will not survive review.
- **Utility is part of security.** A defence that blocks everything scores perfectly on attack success and is useless. The proposal already recognises this, and the literature increasingly reports utility alongside security.

---

## 3. Literature Landscape

### 3.1 Foundational Information-Flow and Taint Work

These works are old and are the theoretical basis the proposal should cite.

- **Denning (1976)**, "A Lattice Model of Secure Information Flow", *Communications of the ACM*. Labels form a lattice; flows must respect it.
- **Bell and LaPadula (1973)** and **Biba (1977)**. Confidentiality and integrity models. Biba is the more relevant one for injection, because it addresses low-integrity data influencing high-integrity objects.
- **Myers and Liskov (1998)**, "A Decentralized Model for Information Flow Control", SOSP. Relevant to multi-party trust, in which different sources carry different authority.
- **Sabelfeld and Myers (2003)**, "Language-Based Information-Flow Security", *IEEE JSAC*. The standard survey.
- **Suh et al. (2004)**, "Secure Program Execution via Dynamic Information Flow Tracking", ASPLOS. Dynamic taint tracking at the hardware and OS level.
- **Enck et al. (2010)**, "TaintDroid", OSDI. Practical dynamic taint tracking for real systems.
- **Bishop and Dilger (1996)**, "Checking for Race Conditions in File Accesses". The canonical treatment of time-of-check to time-of-use (TOCTOU) problems. TrustFlow's Scenario 6 belongs to this lineage.
- **Miller (2006)**, PhD thesis on object capabilities and robust composition. Relevant to capability-style designs.

### 3.2 Indirect Prompt Injection and Benchmarks

- **Greshake et al. (2023)**, "Not What You've Signed Up For", AISec. The founding paper on indirect injection against LLM-integrated applications.
- **Liu et al. (2023)**, HouYi, on prompt injection against LLM-integrated applications.
- **Zhan et al. (2024)**, "InjecAgent", Findings of ACL. Benchmark of indirect injection against tool-integrated agents.
- **Debenedetti et al. (2024)**, "AgentDojo", NeurIPS Datasets and Benchmarks. Dynamic environment that evaluates attacks and defences using state-based utility and security checks. **This is the closest existing methodology to TrustFlow's "verify actual execution outcome" principle.** It must be cited and compared against.
- **Zhang et al. (2024)**, "Agent Security Bench (ASB)", arXiv:2410.02644, later at ICLR 2025. Formalises and benchmarks attacks and defences across agent scenarios.
- **Hines et al. (2024)**, "Spotlighting", Microsoft. Marks untrusted input with transformations so the model can distinguish it. A standard prompt-level baseline, which TrustFlow's Baseline B should include.

### 3.3 Memory Poisoning

- **Chen et al. (2024)**, "AgentPoison", NeurIPS. Poisons memory or knowledge bases to redirect agents.
- **Dong et al. (2025)**, "MINJA", arXiv:2503.03704 **[verify ID]**. Memory injection through ordinary query interaction, without direct write access.
- **Dash et al. (2026)**, "From Untrusted Input to Trusted Memory: A Systematic Study of Memory Poisoning Attacks in LLM Agents" **[verify]**. A systematic study that TrustFlow's threat model should engage with directly.
- **Recent 2026 work** surfaced in search, including "Injection-Execution Dissociation" (arXiv:2605.08442), "Hidden in Memory: Sleeper Memory Poisoning" **[verify]**, "Zombie Agents" **[verify]**, "MemMorph" **[verify]** and "Mem-SecBench" (arXiv:2607.27080) **[verify]**. Together these show memory poisoning is an established attack class with its own benchmarks.

### 3.4 Information-Flow Control and Taint Tracking for Agents

This is the most crowded area and the most directly competitive with TrustFlow's tracker and authorisation engine.

- **Costa et al. (2025)**, "Securing AI Agents with Information-Flow Control", arXiv:2505.23643. Applies IFC to agents, tracking untrusted flow and enforcing policies on tool use. Cited by almost every 2026 paper in this space.
- **Debenedetti et al. (2025)**, "Defeating Prompt Injections by Design" (CaMeL), arXiv:2503.18813, published at SaTML 2026. Separates the trusted control flow from untrusted data. A privileged planner writes the program; a quarantined model handles untrusted data, and capabilities restrict what values can flow into tools. **This is the strongest design precedent for TrustFlow's "do not trust the LLM's reasoning" principle, and it is a required baseline.**
- **Shi et al. (2025)**, "Progent", programmable privilege control for LLM agents. Least-privilege policies on tool calls.
- **Wu et al. (2024)**, "IsolateGPT", NDSS 2025. Execution isolation architecture for agent systems.
- **Recent 2026 work** **[verify all]**: "Ghost in the Agent: Redefining Information Flow Tracking for LLM Agents" (arXiv:2604.23374); "APPA: Recoverable Information-Flow Control for Real-World LLM Agents"; "The Granularity Mismatch in Agent Security: Argument-Level Provenance Solves Enforcement and Isolates the LLM Reasoning Bottleneck" (arXiv:2605.11039); "Reachability-Based Capability Confinement for LLM Agents under Indirect Prompt Injection"; and "AgentSpec", customisable runtime enforcement.

### 3.5 Provenance for Memory and Authorisation (Closest to TrustFlow's Core Claim)

This is the area that most directly overlaps with TrustFlow's central pitch. Each entry below claims some part of what TrustFlow proposes.

- **"Memory Provenance Laundering in LLM Agents: A Non-Amplification Firewall for Persistent Memory"** (arXiv:2607.29167) **[verify]**. Its stated target is the memory boundary *after summarisation has removed surface injection strings*, and it introduces source authority as a property. **This paper overlaps most with TrustFlow's Phase 2 and Phase 4 claims and must be read in full.**
- **"MemLineage: Lineage-Guided Enforcement for LLM Agent Memory"** **[verify]**. Lineage tracking for memory, which is close to the proposal's provenance graph.
- **"Securing LLM-Agent Long-Term Memory Against Poisoning: Non-Malleable, Origin-Bound Authority with Machine-Checked Guarantees"** **[verify]**. Origin-bound authority for memory with formal guarantees.
- **"Sleeper Channels and Provenance Gates"** (arXiv:2605.13471) **[verify]**. Persistent injection in always-on agents, with provenance gating as a defence.
- **"Ask, Forget, Repair: What Provenance-Gated Agent Memory Costs Across Six Language Models"** **[verify]**. Measures the cost of provenance-gated memory. **This is directly relevant to TrustFlow's false-positive and utility metrics.**
- **"Utility Under Attack: Agent Memory Poisoning and the Limits of Content Screening and Provenance Ranking"** **[verify]**. Argues that screening and provenance ranking have limits, which supports the proposal's emphasis on enforcement over detection.
- **AuthGraph** (2026) **[verify]**. "Aligning provenance with authorisation for LLM agent security." This is close to TrustFlow's Context-Aware Authorization Engine.
- **"LLM Agent Authorization Across Context Compaction"** (arXiv:2611.32194) **[verify]**. Addresses authorisation when context is compressed, which is precisely the summarisation case.

### 3.6 Authorisation Policy and Least Privilege

- **Meta AI Security (2025)**, "Agents Rule of Two". A practical principle: an agent should not simultaneously combine untrusted input, access to sensitive data and the ability to change state or communicate externally without human review. **This is a simple, well-known baseline for TrustFlow's ALLOW / DENY / REQUIRE_HUMAN_APPROVAL logic. TrustFlow should explain what it adds beyond it.**
- **Willison (2025)**, the "lethal trifecta" framing of the same combination, popularised in practitioner circles.
- **"Taming Various Privilege Escalation in LLM-Based Agent Systems: A Mandatory Access Control Framework"** (arXiv:2601.11893) **[verify]**.

### 3.7 MCP Gateways and Tool Poisoning

MCP security is now a crowded practitioner space. Several works directly match TrustFlow's gateway component.

- **Invariant Labs (2025)**, tool poisoning attacks on MCP, describing malicious instructions in tool descriptions. This is the origin of TrustFlow's Scenario 4 concern.
- **Microsoft, Agent Governance Toolkit (April 2026, public preview)**. Open-source runtime governance between an MCP client and servers, with per-call policy evaluation in YAML, OPA/Rego or Cedar, agent identity and a privilege-ring model. **This is the most direct competitor to TrustFlow's Runtime Security Gateway.**
- **MCPKernel** (PyPI, last released March 2026). Open-source MCP/A2A gateway with policy enforcement, taint tracking, sandboxed execution and deterministic audit envelopes.
- **MCP Bouncer** (community project). Tool-poisoning scanning, hash-locking of approved tools against rug pulls, and allow/deny/ask policy. The rug-pull protection is directly relevant to TrustFlow's Phase 4 "validate tool identity and metadata".
- **AgentGate** (PyPI). Runtime gateway that tracks data flow across tool calls and is measured against an open attack benchmark. Its published results are useful for TrustFlow: it reports 0% detection of subtle, keyword-free poisoning, which the authors call the main open problem. **That gap is a legitimate research target.**
- **bastiongate**, **mcp-ztgateway** (sandbox syscall profiling with seccomp). Further examples of a gateway layer that TrustFlow would be compared against.

**Implication.** A reader in 2027 may ask why a new MCP gateway is needed. The answer cannot be "a gateway that enforces policy". It has to be something these tools do not measure or do not do.

### 3.8 Adaptive Attacks and Evaluation Methodology

- **Nasr et al. (2025)**, "The Attacker Moves Second", arXiv:2510.09023. Adaptive attacks bypass many published defences. TrustFlow's evaluation needs an adaptive attacker in every configuration.
- **AgentDojo** and **ASB** (above) supply the state-based evaluation pattern.

---

## 4. Component-by-Component Novelty Assessment

| TrustFlow component | Closest prior work | Overlap | Verdict |
|---|---|---|---|
| Provenance Tracking Engine (labels, trust classes, transformation history) | IFC for agents (Costa et al.), Ghost in the Agent, MemLineage, PPMF | High | Not novel as a concept |
| Cross-Agent Information-Flow Tracker | Multi-agent injection work, SoK on multi-agent safety (2026) **[verify]** | Medium to high | Partly covered; the multi-agent specifics need checking |
| Context-Aware Authorization Engine (independent of the LLM) | CaMeL, Progent, Rule of Two, AuthGraph, Microsoft AGT | High | Not novel; the principle is the consensus position |
| Runtime Security Gateway (intercept, enforce, log) | AGT, MCPKernel, MCP Bouncer, AgentGate, bastiongate | Very high | Not novel as a standalone artefact |
| Memory Guard (provenance across persistent memory) | PPMF, MemLineage, origin-bound memory authority, provenance-gated memory | Very high | The most crowded component; differentiation required |
| Security Evaluation and Audit Engine (verify actual outcome, not agent text) | AgentDojo state checks, ASB | Medium | Methodologically established; the "claimed block vs executed" framing is a useful but incremental angle |
| Resource-state TOCTOU protection (Scenario 6) | Classical TOCTOU literature; few agent-specific works found in this search | Low to medium | **Possible gap**, needs a targeted search before claiming |
| Provenance preservation under LLM summarisation as a measured quantity | PPMF, "Utility Under Attack", "Ask, Forget, Repair" | High | Overlaps; measurement design must be distinct |

**Overall.** The proposal's combination of components is not novel. Each component is a known idea, and the integrated system is what most 2026 papers already build or propose. A reviewer would likely ask for a comparison against CaMeL, AgentDojo, Microsoft AGT, and at least one memory-provenance paper. If the proposal cannot show a measured difference from those, it will be treated as an engineering exercise.

---

## 5. What TrustFlow Must Not Claim

Based on the literature, the following claims should be avoided or qualified:

1. "First system to track provenance across agents or memory." Several papers claim this.
2. "Independent authorisation prevents injection." Independence is the consensus design; the claim must be about specific measured outcomes.
3. "Provenance survives summarisation." This is the research question, not a result. Phrase it as a hypothesis to test.
4. Any universal security guarantee. The proposal already says this; keep it.
5. Any claim based only on static attacks. Adaptive attackers are mandatory.

---

## 6. Options for a Defensible Contribution

Four directions are realistic. They are not mutually exclusive, but a single-developer project should pick one or at most two.

**Option A. Measurement study of provenance loss under LLM transformations.** Quantify how labels are lost or corrupted under summarisation, paraphrase, translation, compression and re-prompting, across several models. Output: a standardised provenance-preservation metric and a dataset. *Risk:* PPMF and "Ask, Forget, Repair" may cover much of this. Read both first. *Strength:* measurement is cheap, reproducible and suits a solo project.

**Option B. Execution-verified benchmark for memory-to-action chains.** Extend AgentDojo-style state checking to chains where untrusted content enters memory, is retrieved later and then triggers a sensitive tool call. Include TOCTOU scenarios and a "claimed versus executed" audit. *Risk:* MemSecBench and related benchmarks may overlap. Check them before committing. *Strength:* benchmarks are heavily cited and the TOCTOU angle is a possible gap.

**Option C. Argument-level enforcement with intent checking.** Most gateways check which tool is called. Option C checks whether each argument's value is justified by the user's stated intent and by its provenance. The granularity-mismatch paper points in this direction, so verify its scope first. *Strength:* it addresses a real weakness the gateways in Section 3.7 leave open.

**Option D. Open, framework-agnostic provenance runtime with honest overhead measurement.** Engineering contribution: a library that carries labels outside the LLM context and measures latency and utility cost rigorously. *Risk:* low novelty. *Strength:* strong portfolio value and a useful artefact for others.

**Recommendation.** Option B, with Option D as the implementation vehicle and Option A's metric as one evaluation component. This keeps the research question narrow, uses an open gap (TOCTOU and memory-to-action chains) and produces both a benchmark and a working system. Confirm the gap with a targeted search before committing.

---

## 7. Mandatory Baselines

Any TrustFlow evaluation should compare against at least:

1. No defence (Baseline A in the proposal).
2. Spotlighting or equivalent prompt-level marking (Baseline B).
3. Rule of Two or a permissions-only gateway, which is the minimal architectural baseline.
4. CaMeL, or a reimplementation of its control/data separation idea, as the strongest design baseline.
5. Microsoft Agent Governance Toolkit or MCPKernel as the practitioner gateway baseline.
6. A memory-provenance method (PPMF or MemLineage, if code is available).

Each baseline must be run under the same attack set, including adaptive attacks.

---

## 8. Recommended Reading Order

1. Greshake et al. (2023), for the threat model.
2. Costa et al. (2025), for IFC for agents.
3. Debenedetti et al. (2025), CaMeL, for the design precedent.
4. Debenedetti et al. (2024), AgentDojo, for evaluation methodology.
5. Nasr et al. (2025), for adaptive attacks.
6. Chen et al. (2024), AgentPoison, and Dash et al. (2026) [verify], for memory poisoning.
7. Memory Provenance Laundering (arXiv:2607.29167) [verify], and MemLineage [verify], for the closest competitor.
8. Microsoft Agent Governance Toolkit documentation, and MCPKernel, for the practitioner landscape.
9. Foundational IFC papers (Denning 1976; Sabelfeld and Myers 2003; Myers and Liskov 1998).

---

## 9. Open Questions for the Literature Phase

1. Does any paper measure TOCTOU-style resource changes between an agent's authorisation check and its execution?
2. Do the memory-provenance papers evaluate utility on legitimate workflows, and at what false-positive rate?
3. Is there a standard benchmark for multi-agent delegation with provenance, or does each paper build its own?
4. Which of the 2026 papers release code? Reproducibility decides which baselines are practical.

---

## 10. Reference Status

| Reference | Status |
|---|---|
| Denning 1976; Bell-LaPadula 1973; Biba 1977; Sabelfeld and Myers 2003; Myers and Liskov 1998; Suh et al. 2004; Enck et al. 2010; Bishop and Dilger 1996; Miller 2006 | Foundational; confirm bibliographic details |
| Perez and Ribeiro 2022; Greshake et al. 2023; Liu et al. 2023; Zou et al. 2023 (GCG) | Well established |
| Zhan et al. 2024 (InjecAgent); Debenedetti et al. 2024 (AgentDojo); Zhang et al. 2024 (ASB, arXiv:2410.02644); Chen et al. 2024 (AgentPoison); Hines et al. 2024 (Spotlighting); Wu et al. 2024 (IsolateGPT) | Well established; confirm venues |
| Costa et al. 2025 (arXiv:2505.23643); Debenedetti et al. 2025 (CaMeL, arXiv:2503.18813); Shi et al. 2025 (Progent); Meta 2025 (Rule of Two); Nasr et al. 2025 (arXiv:2510.09023) | Likely correct; confirm |
| Dong et al. 2025 (MINJA); Dash et al. 2026; PPMF (arXiv:2607.29167); MemLineage; AuthGraph; Ghost in the Agent (arXiv:2604.23374); granularity mismatch (arXiv:2605.11039); Mem-SecBench (arXiv:2607.27080); and the other 2026 items marked [verify] | Surfaced by search; authors and content must be read before citing |
| Microsoft Agent Governance Toolkit (April 2026); MCPKernel; MCP Bouncer; AgentGate; bastiongate; mcp-ztgateway | Open-source or preview projects; cite as software with version and date |
