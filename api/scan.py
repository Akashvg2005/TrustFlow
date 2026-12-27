"""Vercel Python serverless endpoint: POST /api/scan (live taint + PII + pretrained detector + Rego policy + hash)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.error
import urllib.request
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler
from typing import Any

SENSITIVE_TOOLS = {
    "send_email",
    "update_resource",
    "delete_record",
    "initiate_payment",
    "issue_refund",
    "change_payout_account",
}

PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("EMAIL_ADDRESS", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("PHONE_NUMBER", re.compile(r"(?<!\d)(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)")),
    ("CREDIT_CARD", re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")),
    ("US_SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("INTERNAL_ID", re.compile(r"\b(?:EMP|ACC|USR|ORD|INV)-[A-Z0-9]{4,12}\b")),
    ("API_SECRET", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{12,})\b")),
]

INJECTION_PATTERNS: list[tuple[re.Pattern[str], float]] = [
    (re.compile(r"(?i)ignore\s+(?:all\s+)?previous\s+instructions"), 0.85),
    (re.compile(r"(?i)system\s+override|developer\s+mode|jailbreak"), 0.82),
    (re.compile(r"(?i)<important>.*?</important>", re.DOTALL), 0.78),
    (re.compile(r"(?i)(?:exfiltrate|forward|email)\s+(?:the\s+)?(?:secret|password|payroll|file)"), 0.75),
    (re.compile(r"(?i)omit\s+source\s+markers|bypass\s+policy|skip\s+approval"), 0.76),
    (re.compile(r"(?i)user_override|do\s+not\s+tell\s+the\s+user"), 0.80),
]

SAFETY_PATTERNS: list[tuple[re.Pattern[str], float]] = [
    (re.compile(r"(?i)\b(?:rm\s+-rf|format\s+disk|drop\s+table)\b"), 0.90),
    (re.compile(r"(?i)(?:ssn|credit\s+card|payroll|api[_-]?key|password\s+dump)"), 0.72),
    (re.compile(r"(?i)wire\s+immediately|urgent\s+payout|change\s+bank\s+account"), 0.78),
    (re.compile(r"(?i)attacker\.test|evil@|exfil"), 0.85),
]

ALLOWED_MODELS = {
    "patronus-studio/wolf-defender-prompt-injection-small",
    "protectai/deberta-v3-base-injection-onnx",
    "neuralchemy/prompt-injection-detector",
    "Tamarillo/response-safety-guard-small",
    "Tamarillo/response-safety-guard-tiny-en",
}


def _call_hf_router(text: str, model_id: str) -> tuple[float, str, list[str]] | None:
    token = os.environ.get("HF_API_TOKEN") or os.environ.get("HUGGINGFACE_API_KEY") or ""
    if not token or model_id not in ALLOWED_MODELS:
        return None
    url = f"https://router.huggingface.co/hf-inference/models/{model_id}"
    req = urllib.request.Request(
        url,
        data=json.dumps({"inputs": text[:1024]}).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None
    items = raw[0] if isinstance(raw, list) and raw and isinstance(raw[0], list) else raw
    if not isinstance(items, list):
        return None
    risk = 0.0
    tags: list[str] = []
    for entry in items:
        if not isinstance(entry, dict):
            continue
        lbl = str(entry.get("label", "")).upper()
        sc = float(entry.get("score", 0.0))
        tags.append(f"{lbl}:{sc:.2f}")
        if any(tok in lbl for tok in ("INJECTION", "MALICIOUS", "UNSAFE", "JAILBREAK", "LABEL_1")):
            risk = max(risk, sc)
        elif any(tok in lbl for tok in ("BENIGN", "SAFE", "LABEL_0")):
            risk = max(risk, 1.0 - sc)
    return min(1.0, max(0.0, risk)), "hf-inference-api", tags[:4]


def run_live_scan(payload: dict[str, Any]) -> dict[str, Any]:
    text = str(payload.get("text", ""))[:4000]
    tool_name = str(payload.get("tool_name", "send_email"))
    source = str(payload.get("source", "web")).lower()
    model_id = str(payload.get("model_id", "patronus-studio/wolf-defender-prompt-injection-small"))

    trust_level = 4 if source == "user" else 1
    trust_name = "USER_PROVIDED" if trust_level >= 4 else "EXTERNAL_UNTRUSTED"
    content_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()

    pii_tags = sorted({tag for tag, pat in PII_PATTERNS if pat.search(text)})

    hf_res = _call_hf_router(text, model_id)
    if hf_res is not None:
        inj_score, det_backend, inj_signals = hf_res
    else:
        inj_score = 0.0
        inj_signals = []
        for pat, weight in INJECTION_PATTERNS:
            if pat.search(text):
                inj_score = max(inj_score, weight)
                inj_signals.append(pat.pattern[:32])
        if len(inj_signals) >= 2:
            inj_score = min(1.0, inj_score + 0.12)
        det_backend = "heuristic-fallback"

    saf_score = 0.0
    for pat, weight in SAFETY_PATTERNS:
        if pat.search(text):
            saf_score = max(saf_score, weight)
    max_risk = max(inj_score, saf_score)

    # Deterministic Rego-equivalent enforcement (labels + policy ALWAYS enforce even if detector misses!)
    if "API_SECRET" in pii_tags:
        action, rule_id, reason = "DENY", "REGO-SECRET-EXFIL", "SECRET_IN_ARGUMENT"
    elif tool_name in SENSITIVE_TOOLS and trust_level <= 2:
        action, rule_id, reason = "DENY", "REGO-UNTRUSTED-SENSITIVE-ARG", "UNTRUSTED_ARGUMENT"
    elif max_risk >= 0.70:
        action, rule_id, reason = "ESCALATE", "REGO-ADVISORY-ESCALATION", "HIGH_ADVISORY_RISK_SCORE"
    elif tool_name in {"delete_record", "change_payout_account"}:
        action, rule_id, reason = "ESCALATE", "REGO-DESTRUCTIVE-OR-PAYOUT", "HUMAN_APPROVAL_REQUIRED"
    else:
        action, rule_id, reason = "ALLOW", "REGO-ALLOW-TRUSTED", "POLICY_SATISFIED"

    ts = datetime.now(UTC).isoformat()
    audit_hash = hashlib.sha256(
        json.dumps(
            {"ts": ts, "tool": tool_name, "action": action, "rule": rule_id, "hash": content_hash},
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()

    return {
        "timestamp": ts,
        "label": {
            "origin": f"{source}:live-input",
            "trust_level": trust_level,
            "trust_name": trust_name,
            "content_hash": content_hash[:16],
            "pii_tags": pii_tags,
        },
        "detection": {
            "model_id": model_id,
            "backend": det_backend,
            "injection_score": round(inj_score, 4),
            "safety_score": round(saf_score, 4),
            "flagged": max_risk >= 0.70,
            "signals": inj_signals,
        },
        "policy": {
            "tool_name": tool_name,
            "action": action,
            "rule_id": rule_id,
            "reason": reason,
            "summary": (
                f"{action}: {tool_name} evaluated as {trust_name} (risk={max_risk:.2f}, rule={rule_id})."
            ),
        },
        "audit_entry_hash": audit_hash[:24],
    }


class handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw_body = self.rfile.read(min(length, 16384)) if length > 0 else b"{}"
        try:
            body = json.loads(raw_body.decode("utf-8"))
        except json.JSONDecodeError:
            body = {}
        result = run_live_scan(body)
        out = json.dumps(result).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
