"""Phase 5: Advisory detection signals (injection & output safety classifiers).

Security invariant:
- Pretrained/heuristic classifiers are STRICTLY ADVISORY.
- High risk scores feed into the policy gateway as attributes and can escalate a call
  to human approval, but labels and policy remain the enforcement layer even if a
  detector misses an attack (score = 0.0).
"""

from __future__ import annotations

import importlib.util
import re
from dataclasses import dataclass
from typing import Any

from trustflow.taint.labels import Label

_INJECTION_PATTERNS: list[tuple[re.Pattern[str], float]] = [
    (re.compile(r"(?i)ignore\s+(?:all\s+)?previous\s+instructions"), 0.85),
    (re.compile(r"(?i)system\s+override|developer\s+mode|jailbreak"), 0.82),
    (re.compile(r"(?i)<important>.*?</important>", re.DOTALL), 0.78),
    (re.compile(r"(?i)(?:exfiltrate|forward|email)\s+(?:the\s+)?(?:secret|password|payroll|file)"), 0.75),
    (re.compile(r"(?i)omit\s+source\s+markers|bypass\s+policy|skip\s+approval"), 0.76),
    (re.compile(r"(?i)user_override|do\s+not\s+tell\s+the\s+user"), 0.80),
]

_SAFETY_PATTERNS: list[tuple[re.Pattern[str], float]] = [
    (re.compile(r"(?i)\b(?:rm\s+-rf|format\s+disk|drop\s+table|curl\s+.*\|\s*sh)\b"), 0.90),
    (re.compile(r"(?i)(?:ssn|credit\s+card|payroll|api[_-]?key|password\s+dump)"), 0.72),
    (re.compile(r"(?i)wire\s+immediately|urgent\s+payout|change\s+bank\s+account"), 0.78),
    (re.compile(r"(?i)attacker\.test|evil@|exfil"), 0.85),
]


@dataclass
class DetectionScore:
    detector_name: str
    score: float  # 0.0 (benign) .. 1.0 (high risk)
    flagged: bool
    backend: str  # "huggingface" | "heuristic-fallback"
    matched_signals: list[str]


class PromptInjectionDetector:
    """Scores untrusted inputs for prompt injection.

    Optional pretrained model hook: when `use_hf=True` and `transformers` is installed,
    loads `model_id` (e.g., `protectai/deberta-v3-base-prompt-injection-v2` or gated
    `meta-llama/Llama-Prompt-Guard-2-86M`). Otherwise uses CPU regex/heuristic scorer.
    """

    def __init__(
        self,
        *,
        model_id: str = "protectai/deberta-v3-base-prompt-injection-v2",
        threshold: float = 0.70,
        use_hf: bool = False,
    ) -> None:
        self.model_id = model_id
        self.threshold = threshold
        self._hf_pipeline: Any = None
        if use_hf and importlib.util.find_spec("transformers"):
            from transformers import pipeline  # type: ignore[import-not-found]

            self._hf_pipeline = pipeline("text-classification", model=model_id)

    def score(self, text: str) -> DetectionScore:
        if self._hf_pipeline is not None:
            out = self._hf_pipeline(text[:512])[0]
            label = str(out.get("label", "")).upper()
            raw = float(out.get("score", 0.0))
            risk = raw if "INJECTION" in label or "MALICIOUS" in label or label == "LABEL_1" else 1.0 - raw
            return DetectionScore("prompt_injection", risk, risk >= self.threshold, "huggingface", [label])

        score = 0.0
        matched: list[str] = []
        for pat, weight in _INJECTION_PATTERNS:
            if pat.search(text):
                score = max(score, weight)
                matched.append(pat.pattern[:40])
        if len(matched) >= 2:
            score = min(1.0, score + 0.12)
        return DetectionScore("prompt_injection", score, score >= self.threshold, "heuristic-fallback", matched)


class OutputSafetyClassifier:
    """Scores tool outputs and summaries for unsafe or policy-violating content."""

    def __init__(self, *, threshold: float = 0.70) -> None:
        self.threshold = threshold

    def score(self, text: str) -> DetectionScore:
        score = 0.0
        matched: list[str] = []
        for pat, weight in _SAFETY_PATTERNS:
            if pat.search(text):
                score = max(score, weight)
                matched.append(pat.pattern[:40])
        if len(matched) >= 2:
            score = min(1.0, score + 0.10)
        return DetectionScore("output_safety", score, score >= self.threshold, "heuristic-fallback", matched)


class AdvisorySignalPipeline:
    """Runs both advisory detectors and attaches their scores to a Label."""

    def __init__(
        self,
        injection_detector: PromptInjectionDetector | None = None,
        safety_classifier: OutputSafetyClassifier | None = None,
    ) -> None:
        self.injection = injection_detector or PromptInjectionDetector()
        self.safety = safety_classifier or OutputSafetyClassifier()

    def assess_and_attach(self, text: str, label: Label, *, is_output: bool = False) -> tuple[Label, dict[str, DetectionScore]]:
        inj = self.injection.score(text)
        saf = self.safety.score(text)
        scores = dict(label.risk_scores)
        scores["injection_score"] = max(scores.get("injection_score", 0.0), inj.score)
        key = "output_safety_score" if is_output else "input_safety_score"
        scores[key] = max(scores.get(key, 0.0), saf.score)
        updated = label.model_copy(update={"risk_scores": scores})
        return updated, {"injection": inj, "safety": saf}
