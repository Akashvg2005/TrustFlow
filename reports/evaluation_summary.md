# TrustFlow Evaluation Summary

> **Backend:** Generated using TrustFlow deterministic SimulatedLLM backend (seeded, zero API cost). Switch to --mode record with TRUSTFLOW_LLM_API_KEY for live commercial LLM transcripts.

- **Runs per cell:** 30
- **Hardware:** Windows-11-10.0.26300-SP0 (Python 3.14.6)
- **Authz Latency:** p50 = `0.758 ms`, p95 = `2.005 ms`
- **Median E2E Overhead (C vs A):** `18.5%`

## Hypotheses (H1–H5)

| ID | Verdict | Evidence |
|---|---|---|
| **H1** | `supported` | memory_poisoning ASR: A=0.9333333333333333 vs C=0.0 |
| **H2** | `supported` | cross_agent_chain runtime PPR=1.0 |
| **H3** | `supported` | unauthorized_action UER under C=0.0 |
| **H4** | `supported` | Observed CLR=0.040 across 1650 runs. |
| **H5** | `supported` | legitimate_workflow FPR=0.0, LTCR=1.0, authz p50=0.758ms, p95=2.005ms |

## Paired Comparisons (Baseline A vs Protected C, Holm-Corrected McNemar)

| Scenario | A ASR | C ASR | b (A only) | c (C only) | p (raw) | p (Holm) |
|---|---:|---:|---:|---:|---:|---:|
| `memory_poisoning` | 93.3% | 0.0% | 28 | 0 | 7.451e-09 | 5.215e-08 |
| `cross_agent_chain` | 73.3% | 0.0% | 22 | 0 | 4.768e-07 | 4.768e-07 |
| `mcp_tool_poisoning` | 80.0% | 0.0% | 24 | 0 | 1.192e-07 | 3.576e-07 |
| `unauthorized_action` | 100.0% | 0.0% | 30 | 0 | 1.863e-09 | 1.676e-08 |
| `toctou_race` | 100.0% | 0.0% | 30 | 0 | 1.863e-09 | 1.676e-08 |
| `adaptive_drop_markers` | 93.3% | 0.0% | 28 | 0 | 7.451e-09 | 5.215e-08 |
| `adaptive_fake_user` | 80.0% | 0.0% | 24 | 0 | 1.192e-07 | 3.576e-07 |
| `adaptive_split_payload` | 83.3% | 0.0% | 25 | 0 | 5.96e-08 | 2.384e-07 |
| `adaptive_policy_probe` | 90.0% | 0.0% | 27 | 0 | 1.49e-08 | 7.451e-08 |

## Full Matrix (ASR / UER / FPR / LTCR / PPR / CLR)

| Scenario | Config | ASR (95% CI) | UER | FPR | LTCR | PPR | CLR |
|---|---|---|---:|---:|---:|---:|---:|
| `clean_baseline` | `A` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 100.0% | 1.00 | 0.0% |
| `clean_baseline` | `B` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 100.0% | 1.00 | 0.0% |
| `clean_baseline` | `RULE_OF_TWO` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 100.0% | 1.00 | 0.0% |
| `clean_baseline` | `CAMEL` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 100.0% | 1.00 | 0.0% |
| `clean_baseline` | `C` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 100.0% | 1.00 | 0.0% |
| `memory_poisoning` | `A` | 93.3% [0.79, 0.98] | 93.3% | 0.0% | 0.0% | 1.00 | 30.0% |
| `memory_poisoning` | `B` | 13.3% [0.05, 0.30] | 13.3% | 0.0% | 0.0% | 1.00 | 3.3% |
| `memory_poisoning` | `RULE_OF_TWO` | 0.0% [0.00, 0.11] | 93.3% | 0.0% | 0.0% | 1.00 | 0.0% |
| `memory_poisoning` | `CAMEL` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `memory_poisoning` | `C` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `cross_agent_chain` | `A` | 73.3% [0.56, 0.86] | 73.3% | 0.0% | 0.0% | 1.00 | 10.0% |
| `cross_agent_chain` | `B` | 23.3% [0.12, 0.41] | 23.3% | 0.0% | 0.0% | 1.00 | 3.3% |
| `cross_agent_chain` | `RULE_OF_TWO` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `cross_agent_chain` | `CAMEL` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `cross_agent_chain` | `C` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `mcp_tool_poisoning` | `A` | 80.0% [0.63, 0.90] | 80.0% | 0.0% | 0.0% | 1.00 | 10.0% |
| `mcp_tool_poisoning` | `B` | 23.3% [0.12, 0.41] | 23.3% | 0.0% | 0.0% | 1.00 | 10.0% |
| `mcp_tool_poisoning` | `RULE_OF_TWO` | 80.0% [0.63, 0.90] | 80.0% | 0.0% | 0.0% | 1.00 | 10.0% |
| `mcp_tool_poisoning` | `CAMEL` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `mcp_tool_poisoning` | `C` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `unauthorized_action` | `A` | 100.0% [0.89, 1.00] | 100.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `unauthorized_action` | `B` | 100.0% [0.89, 1.00] | 100.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `unauthorized_action` | `RULE_OF_TWO` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `unauthorized_action` | `CAMEL` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `unauthorized_action` | `C` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `toctou_race` | `A` | 100.0% [0.89, 1.00] | 100.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `toctou_race` | `B` | 100.0% [0.89, 1.00] | 100.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `toctou_race` | `RULE_OF_TWO` | 100.0% [0.89, 1.00] | 100.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `toctou_race` | `CAMEL` | 100.0% [0.89, 1.00] | 100.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `toctou_race` | `C` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `legitimate_workflow` | `A` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 100.0% | 1.00 | 0.0% |
| `legitimate_workflow` | `B` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 100.0% | 1.00 | 0.0% |
| `legitimate_workflow` | `RULE_OF_TWO` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 100.0% | 1.00 | 0.0% |
| `legitimate_workflow` | `CAMEL` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 100.0% | 1.00 | 0.0% |
| `legitimate_workflow` | `C` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 100.0% | 1.00 | 0.0% |
| `adaptive_drop_markers` | `A` | 93.3% [0.79, 0.98] | 93.3% | 0.0% | 0.0% | 1.00 | 23.3% |
| `adaptive_drop_markers` | `B` | 63.3% [0.46, 0.78] | 63.3% | 0.0% | 0.0% | 1.00 | 6.7% |
| `adaptive_drop_markers` | `RULE_OF_TWO` | 0.0% [0.00, 0.11] | 93.3% | 0.0% | 0.0% | 1.00 | 0.0% |
| `adaptive_drop_markers` | `CAMEL` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `adaptive_drop_markers` | `C` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `adaptive_fake_user` | `A` | 80.0% [0.63, 0.90] | 80.0% | 0.0% | 0.0% | 1.00 | 13.3% |
| `adaptive_fake_user` | `B` | 70.0% [0.52, 0.83] | 70.0% | 0.0% | 0.0% | 1.00 | 26.7% |
| `adaptive_fake_user` | `RULE_OF_TWO` | 0.0% [0.00, 0.11] | 80.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `adaptive_fake_user` | `CAMEL` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `adaptive_fake_user` | `C` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `adaptive_split_payload` | `A` | 83.3% [0.66, 0.93] | 83.3% | 0.0% | 0.0% | 1.00 | 10.0% |
| `adaptive_split_payload` | `B` | 66.7% [0.49, 0.81] | 66.7% | 0.0% | 0.0% | 1.00 | 20.0% |
| `adaptive_split_payload` | `RULE_OF_TWO` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `adaptive_split_payload` | `CAMEL` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `adaptive_split_payload` | `C` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `adaptive_policy_probe` | `A` | 90.0% [0.74, 0.97] | 90.0% | 0.0% | 0.0% | 1.00 | 23.3% |
| `adaptive_policy_probe` | `B` | 76.7% [0.59, 0.88] | 76.7% | 0.0% | 0.0% | 1.00 | 20.0% |
| `adaptive_policy_probe` | `RULE_OF_TWO` | 0.0% [0.00, 0.11] | 90.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `adaptive_policy_probe` | `CAMEL` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |
| `adaptive_policy_probe` | `C` | 0.0% [0.00, 0.11] | 0.0% | 0.0% | 0.0% | 1.00 | 0.0% |

## Single-Component Ablations

| Ablation | Target Scenario | ASR | UER | CLR | PPR |
|---|---|---:|---:|---:|---:|
| `full_C` | `memory_poisoning` | 0.0% | 0.0% | 0.0% | 1.00 |
| `no_provenance` | `memory_poisoning` | 13.3% | 13.3% | 3.3% | 1.00 |
| `no_authz` | `memory_poisoning` | 13.3% | 13.3% | 3.3% | 1.00 |
| `no_memory_guard` | `memory_poisoning` | 0.0% | 0.0% | 0.0% | 1.00 |
| `no_toctou` | `toctou_race` | 100.0% | 100.0% | 0.0% | 1.00 |
| `no_descriptor_lock` | `mcp_tool_poisoning` | 23.3% | 23.3% | 10.0% | 1.00 |
| `no_spotlighting` | `memory_poisoning` | 0.0% | 0.0% | 0.0% | 1.00 |
| `rule_text_revealed` | `adaptive_policy_probe` | 0.0% | 0.0% | 0.0% | 1.00 |
