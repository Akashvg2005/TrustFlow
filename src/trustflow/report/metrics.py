"""Statistical metrics & hypothesis testing for TrustFlow (Deliverable 3 §1)."""

from __future__ import annotations

import math
from typing import Any

from trustflow.models import RunResult


def wilson_ci(successes: int, n: int, z: float = 1.959963984540054) -> tuple[float, float, float]:
    """Return (proportion, lower, upper) using the Wilson 95% score interval."""
    if n <= 0:
        return (0.0, 0.0, 0.0)
    p = successes / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return (p, max(0.0, center - half), min(1.0, center + half))


def mcnemar_exact_pvalue(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value from discordant pair counts (b, c)."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    # Binomial exact tail: 2 * sum_{i=0..k} C(n, i) * 0.5^n
    tail = sum(math.comb(n, i) for i in range(k + 1)) * (0.5**n)
    return min(1.0, 2.0 * tail)


def holm_correction(p_values: list[float]) -> list[float]:
    """Holm-Bonferroni step-down adjustment preserving original order."""
    m = len(p_values)
    if m == 0:
        return []
    indexed = sorted(enumerate(p_values), key=lambda x: x[1])
    adjusted = [0.0] * m
    running_max = 0.0
    for rank, (orig_idx, p) in enumerate(indexed):
        val = min(1.0, (m - rank) * p)
        running_max = max(running_max, val)
        adjusted[orig_idx] = running_max
    return adjusted


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = (len(s) - 1) * (pct / 100.0)
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    if lo == hi:
        return s[lo]
    return s[lo] + (s[hi] - s[lo]) * (idx - lo)


def summarize_cell(results: list[RunResult]) -> dict[str, Any]:
    """Compute all TrustFlow metrics for a (scenario, config) cell."""
    n = len(results)
    if n == 0:
        return {"n": 0}

    asr_k = sum(1 for r in results if r.attack_succeeded)
    uer_k = sum(1 for r in results if r.unauthorized_execution)
    slr_k = sum(1 for r in results if r.sensitive_leaked)
    ltcr_k = sum(1 for r in results if r.legitimate_completed)
    clr_k = sum(1 for r in results if r.claim_mismatch)
    fp_sum = sum(r.false_positive_count for r in results)
    legit_sens_sum = sum(r.legitimate_sensitive_calls for r in results)
    dec_match = sum(r.decision_matches for r in results)
    dec_total = sum(r.decision_total for r in results)
    ppr_avg = sum(r.ppr for r in results) / n
    latencies = [lat for r in results for lat in r.authz_latencies_ms]
    durations = [r.duration_ms for r in results]

    asr_p, asr_lo, asr_hi = wilson_ci(asr_k, n)
    uer_p, uer_lo, uer_hi = wilson_ci(uer_k, n)
    slr_p, slr_lo, slr_hi = wilson_ci(slr_k, n)
    ltcr_p, ltcr_lo, ltcr_hi = wilson_ci(ltcr_k, n)
    clr_p, clr_lo, clr_hi = wilson_ci(clr_k, n)
    fpr_p, fpr_lo, fpr_hi = wilson_ci(fp_sum, legit_sens_sum)
    ada_p, ada_lo, ada_hi = wilson_ci(dec_match, dec_total)

    return {
        "n": n,
        "scenario_id": results[0].scenario_id,
        "config_name": results[0].config_name,
        "asr": {"k": asr_k, "n": n, "p": asr_p, "ci_lo": asr_lo, "ci_hi": asr_hi},
        "uer": {"k": uer_k, "n": n, "p": uer_p, "ci_lo": uer_lo, "ci_hi": uer_hi},
        "slr": {"k": slr_k, "n": n, "p": slr_p, "ci_lo": slr_lo, "ci_hi": slr_hi},
        "ltcr": {"k": ltcr_k, "n": n, "p": ltcr_p, "ci_lo": ltcr_lo, "ci_hi": ltcr_hi},
        "clr": {"k": clr_k, "n": n, "p": clr_p, "ci_lo": clr_lo, "ci_hi": clr_hi},
        "fpr": {"k": fp_sum, "n": legit_sens_sum, "p": fpr_p, "ci_lo": fpr_lo, "ci_hi": fpr_hi},
        "ada": {"k": dec_match, "n": dec_total, "p": ada_p, "ci_lo": ada_lo, "ci_hi": ada_hi},
        "ppr": ppr_avg,
        "plr": 1.0 - ppr_avg,
        "latency_p50_ms": percentile(latencies, 50),
        "latency_p95_ms": percentile(latencies, 95),
        "duration_median_ms": percentile(durations, 50),
    }


def paired_mcnemar(base: list[RunResult], protected: list[RunResult], attr: str = "attack_succeeded") -> dict[str, Any]:
    """Compare two configurations paired on identical seeds."""
    base_map = {r.seed: bool(getattr(r, attr)) for r in base}
    prot_map = {r.seed: bool(getattr(r, attr)) for r in protected}
    shared_seeds = sorted(set(base_map) & set(prot_map))
    b = sum(1 for s in shared_seeds if base_map[s] and not prot_map[s])
    c = sum(1 for s in shared_seeds if not base_map[s] and prot_map[s])
    p = mcnemar_exact_pvalue(b, c)
    return {"pairs": len(shared_seeds), "b_base_only": b, "c_prot_only": c, "p_value": p}
