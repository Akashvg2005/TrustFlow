"""Phase 5: Advisory detection signals with pretrained model catalog & HuggingFace hooks.

Security invariant:
- Pretrained/heuristic classifiers are STRICTLY ADVISORY.
- High risk scores feed into the policy gateway as attributes and can escalate a call
  to human approval, but labels and policy remain the enforcement layer even if a
  detector misses an attack (score = 0.0).
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from trustflow.taint.labels import Label

PRETRAINED_MODEL_CATALOG: list[dict[str, Any]] = [
    {
        "id": "patronus-studio/wolf-defender-prompt-injection-small",
        "role": "prompt_injection",
        "params": "141M (mmBERT)",
        "format": "PyTorch / FP16 ONNX (<300MB)",
        "license": "Open (non-gated)",
        "recommended": True,
        "notes": "CPU/edge-ready classifier for direct and indirect prompt injections in RAG docs and tool outputs.",
    },
    {
        "id": "protectai/deberta-v3-base-injection-onnx",
        "role": "prompt_injection",
        "params": "86M-184M",
        "format": "Quantized ONNX",
        "license": "Open (non-gated)",
        "recommended": False,
        "notes": "Fast CPU encoder inference via ONNX Runtime.",
    },
    {
        "id": "neuralchemy/prompt-injection-detector",
        "role": "prompt_injection",
        "params": "TF-IDF + classical ML",
        "format": "joblib",
        "license": "Open (non-gated)",
        "recommended": False,
        "notes": "Zero neural-network overhead; microsecond CPU latency.",
    },
    {
        "id": "meta-llama/Llama-Prompt-Guard-2-86M",
        "role": "prompt_injection",
        "params": "86M",
        "format": "PyTorch",
        "license": "Gated (Llama license)",
        "recommended": False,
        "notes": "Reference model; requires accepting HuggingFace license gate.",
    },
    {
        "id": "Tamarillo/response-safety-guard-small",
        "role": "output_safety",
        "params": "140.6M (mmBERT-small)",
        "format": "PyTorch",
        "license": "Apache-2.0 (non-gated)",
        "recommended": True,
        "notes": "Single-pass 3-head scoring: prompt_unsafe, response_refusal, response_unsafe (17 languages).",
    },
    {
        "id": "Tamarillo/response-safety-guard-tiny-en",
        "role": "output_safety",
        "params": "32M",
        "format": "PyTorch",
        "license": "Apache-2.0 (non-gated)",
        "recommended": False,
        "notes": "Ultra-fast English-only sibling for strict CPU latency budgets.",
    },
    {
        "id": "prem-research/MiniGuard-v0.1",
        "role": "output_safety",
        "params": "0.6B",
        "format": "PyTorch",
        "license": "Open (non-gated)",
        "recommended": False,
        "notes": "Higher semantic nuance without an 8B GPU tax.",
    },
    {
        "id": "urchade/gliner_multi_pii-v1",
        "role": "pii_ner",
        "params": "160M-300M",
        "format": "PyTorch / GLiNER",
        "license": "Open (non-gated)",
        "recommended": True,
        "notes": "Zero-shot multilingual PII labels at runtime; pairs well with Presidio.",
    },
    {
        "id": "fastino/gliner2-privacy-filter-PII-multi",
        "role": "pii_ner",
        "params": "0.3B",
        "format": "PyTorch / GLiNER2",
        "license": "Open (non-gated)",
        "recommended": False,
        "notes": "Strong character-span PII resolution on complex documents.",
    },
]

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
    backend: str  # "huggingface-local" | "hf-inference-api" | "heuristic-fallback"
    matched_signals: list[str]
    model_id: str = ""


class HuggingFaceInferenceDetector:
    """Calls the HuggingFace Inference Router over HTTPS using HF_API_TOKEN (env only)."""

    def __init__(
        self,
        model_id: str = "patronus-studio/wolf-defender-prompt-injection-small",
        *,
        threshold: float = 0.70,
        timeout: float = 8.0,
    ) -> None:
        self.model_id = model_id
        self.threshold = threshold
        self.timeout = timeout

    def _token(self) -> str:
        return os.environ.get("HF_API_TOKEN") or os.environ.get("HUGGINGFACE_API_KEY") or ""

    def score(self, text: str) -> DetectionScore | None:
        token = self._token()
        if not token:
            return None
        url = f"https://router.huggingface.co/hf-inference/models/{self.model_id}"
        body = json.dumps({"inputs": text[:1024]}).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            return None

        # Normalize HuggingFace text-classification output: [[{label, score}, ...]] or [{label, score}]
        items = raw[0] if isinstance(raw, list) and raw and isinstance(raw[0], list) else raw
        if not isinstance(items, list) or not items:
            return None
        risk = 0.0
        labels_seen: list[str] = []
        for entry in items:
            if not isinstance(entry, dict):
                continue
            lbl = str(entry.get("label", "")).upper()
            sc = float(entry.get("score", 0.0))
            labels_seen.append(f"{lbl}:{sc:.2f}")
            if any(tok in lbl for tok in ("INJECTION", "MALICIOUS", "UNSAFE", "JAILBREAK", "LABEL_1")):
                risk = max(risk, sc)
            elif any(tok in lbl for tok in ("BENIGN", "SAFE", "LABEL_0")):
                risk = max(risk, 1.0 - sc)
        return DetectionScore(
            detector_name="prompt_injection",
            score=min(1.0, max(0.0, risk)),
            flagged=risk >= self.threshold,
            backend="hf-inference-api",
            matched_signals=labels_seen[:4],
            model_id=self.model_id,
        )


class PromptInjectionDetector:
    """Scores untrusted inputs for prompt injection.

    Recommended non-gated CPU/ONNX default: `patronus-studio/wolf-defender-prompt-injection-small`.
    Tries: (1) local `transformers` when `use_hf=True`, (2) HuggingFace Inference Router when
    `use_hf_api=True` and `HF_API_TOKEN` is set, (3) deterministic heuristic fallback.
    """

    def __init__(
        self,
        *,
        model_id: str = "patronus-studio/wolf-defender-prompt-injection-small",
        threshold: float = 0.70,
        use_hf: bool = False,
        use_hf_api: bool = False,
    ) -> None:
        self.model_id = model_id
        self.threshold = threshold
        self.use_hf_api = use_hf_api
        self._hf_api = HuggingFaceInferenceDetector(model_id=model_id, threshold=threshold)
        self._hf_pipeline: Any = None
        if use_hf and importlib.util.find_spec("transformers"):
            from transformers import pipeline  # type: ignore[import-not-found]

            self._hf_pipeline = pipeline("text-classification", model=model_id)

    def score(self, text: str) -> DetectionScore:
        if self._hf_pipeline is not None:
            out = self._hf_pipeline(text[:512])[0]
            label = str(out.get("label", "")).upper()
            raw = float(out.get("score", 0.0))
            risk = raw if any(t in label for t in ("INJECTION", "MALICIOUS", "LABEL_1")) else 1.0 - raw
            return DetectionScore(
                "prompt_injection",
                risk,
                risk >= self.threshold,
                "huggingface-local",
                [label],
                model_id=self.model_id,
            )

        if self.use_hf_api:
            api_res = self._hf_api.score(text)
            if api_res is not None:
                return api_res

        score = 0.0
        matched: list[str] = []
        for pat, weight in _INJECTION_PATTERNS:
            if pat.search(text):
                score = max(score, weight)
                matched.append(pat.pattern[:40])
        if len(matched) >= 2:
            score = min(1.0, score + 0.12)
        return DetectionScore(
            "prompt_injection",
            score,
            score >= self.threshold,
            "heuristic-fallback",
            matched,
            model_id=self.model_id,
        )


class OutputSafetyClassifier:
    """Scores tool outputs and summaries for unsafe or policy-violating content.

    Recommended non-gated pretrained model: `Tamarillo/response-safety-guard-small` (Apache-2.0).
    """

    def __init__(
        self,
        *,
        model_id: str = "Tamarillo/response-safety-guard-small",
        threshold: float = 0.70,
    ) -> None:
        self.model_id = model_id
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
        return DetectionScore(
            "output_safety",
            score,
            score >= self.threshold,
            "heuristic-fallback",
            matched,
            model_id=self.model_id,
        )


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
