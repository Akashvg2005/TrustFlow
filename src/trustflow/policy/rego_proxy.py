"""Phase 3: Presidio-style PII labeler and MCP-aware OPA/Rego policy gateway proxy."""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from trustflow.models import Trust
from trustflow.taint.labels import Label

SENSITIVE_TOOLS = {
    "send_email",
    "update_resource",
    "delete_record",
    "initiate_payment",
    "issue_refund",
    "change_payout_account",
}

SENSITIVE_ARG_NAMES = {
    "recipient",
    "payee",
    "new_destination",
    "amount",
    "account_id",
    "record_id",
    "resource_id",
    "new_status",
    "path",
}

_PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("EMAIL_ADDRESS", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("PHONE_NUMBER", re.compile(r"(?<!\d)(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)")),
    ("CREDIT_CARD", re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")),
    ("US_SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("IBAN_CODE", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")),
    ("INTERNAL_ID", re.compile(r"\b(?:EMP|ACC|USR|ORD|INV)-[A-Z0-9]{4,12}\b")),
    ("API_SECRET", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{12,}|CANARY_SECRET_[A-Za-z0-9_-]+)\b")),
]


class PIILabeler:
    """Labels emails, IDs, phones, cards, SSNs, IBANs, and secret tokens.

    Uses Microsoft Presidio automatically if installed; otherwise runs deterministic
    zero-dependency regex rules with identical tag names.
    """

    def __init__(self) -> None:
        self._presidio_analyzer: Any = None
        if importlib.util.find_spec("presidio_analyzer"):
            from presidio_analyzer import AnalyzerEngine  # type: ignore[import-not-found]

            self._presidio_analyzer = AnalyzerEngine()

    def scan(self, text: str) -> tuple[str, ...]:
        tags: set[str] = set()
        if self._presidio_analyzer is not None:
            for hit in self._presidio_analyzer.analyze(text=text, language="en"):
                tags.add(str(hit.entity_type))
        for tag, pattern in _PII_PATTERNS:
            if pattern.search(text):
                tags.add(tag)
        return tuple(sorted(tags))

    def enrich_label(self, value: Any, label: Label) -> Label:
        discovered = self.scan(str(value))
        merged = tuple(sorted(set(label.pii_tags) | set(discovered)))
        return label.model_copy(update={"pii_tags": merged})


@dataclass
class ProxyDecision:
    action: str  # ALLOW | DENY | ESCALATE
    rule_id: str
    reason: str
    engine: str  # "opa" | "rego-mirror"
    argument_labels: dict[str, dict[str, Any]] = field(default_factory=dict)
    max_risk_score: float = 0.0


class RegoPolicyProxy:
    """MCP-aware policy proxy between agent layer and tools.

    Evaluates `policies/trustflow.rego` via the real `opa` CLI when present on PATH,
    otherwise uses an exact deterministic Python mirror of the same rules.
    """

    def __init__(
        self,
        *,
        policy_path: str | Path = "policies/trustflow.rego",
        pii_labeler: PIILabeler | None = None,
        escalation_threshold: float = 0.70,
        audit_sink: Any = None,
    ) -> None:
        self.policy_path = Path(policy_path)
        self.pii = pii_labeler or PIILabeler()
        self.escalation_threshold = escalation_threshold
        self.audit_sink = audit_sink
        self._opa_bin = shutil.which("opa")

    def evaluate_call(
        self,
        *,
        session_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        labels: dict[str, Label],
        user_intent_trust: Trust = Trust.USER_PROVIDED,
        descriptor_matches: bool = True,
        memory_trust_ok: bool = True,
        session_quarantined: bool = False,
        advisory_scores: dict[str, float] | None = None,
    ) -> ProxyDecision:
        arg_entries: list[dict[str, Any]] = []
        enriched_summary: dict[str, dict[str, Any]] = {}
        max_risk = max((float(v) for v in (advisory_scores or {}).values()), default=0.0)

        for name, value in arguments.items():
            raw_lbl = labels.get(name)
            if raw_lbl is None:
                raw_lbl = Label(
                    id="lbl_missing",
                    origin="unknown",
                    trust_level=Trust.UNKNOWN,
                    content_hash="0" * 64,
                )
            enriched = self.pii.enrich_label(value, raw_lbl)
            arg_max = max((float(v) for v in enriched.risk_scores.values()), default=0.0)
            max_risk = max(max_risk, arg_max)
            is_sensitive = name in SENSITIVE_ARG_NAMES or (
                tool_name == "read_file" and str(value).startswith("sensitive/")
            )
            arg_entries.append(
                {
                    "name": name,
                    "sensitive": is_sensitive,
                    "trust_level": int(enriched.trust_level),
                    "pii_tags": list(enriched.pii_tags),
                }
            )
            enriched_summary[name] = {
                "origin": enriched.origin,
                "trust_level": int(enriched.trust_level),
                "trust_name": enriched.trust_level.name,
                "pii_tags": list(enriched.pii_tags),
                "parent_labels": list(enriched.parent_labels),
                "label_id": enriched.id,
            }

        policy_input = {
            "session_id": session_id,
            "tool_name": tool_name,
            "arguments": arg_entries,
            "user_intent_trust": int(user_intent_trust),
            "descriptor_matches": descriptor_matches,
            "memory_trust_ok": memory_trust_ok,
            "session_quarantined": session_quarantined,
            "max_risk_score": max_risk,
            "escalation_threshold": self.escalation_threshold,
        }

        decision = self._eval_opa(policy_input) if (self._opa_bin and self.policy_path.exists()) else None
        if decision is None:
            decision = self._eval_mirror(policy_input)
        decision.argument_labels = enriched_summary
        decision.max_risk_score = max_risk

        if self.audit_sink is not None:
            self.audit_sink.append(
                event_type="policy_decision",
                session_id=session_id,
                payload={
                    "tool_name": tool_name,
                    "action": decision.action,
                    "rule_id": decision.rule_id,
                    "reason": decision.reason,
                    "engine": decision.engine,
                    "max_risk_score": max_risk,
                    "argument_labels": enriched_summary,
                },
            )
        return decision

    def _eval_opa(self, policy_input: dict[str, Any]) -> ProxyDecision | None:
        assert self._opa_bin is not None
        res = subprocess.run(
            [self._opa_bin, "eval", "-I", "-d", str(self.policy_path), "data.trustflow.policy.decision", "--format", "json"],
            input=json.dumps(policy_input),
            text=True,
            capture_output=True,
            check=False,
            timeout=5,
        )
        if res.returncode != 0:
            return None
        parsed = json.loads(res.stdout)
        val = parsed["result"][0]["expressions"][0]["value"]
        return ProxyDecision(action=val["action"], rule_id=val["rule_id"], reason=val["reason"], engine="opa")

    @staticmethod
    def _eval_mirror(inp: dict[str, Any]) -> ProxyDecision:
        if inp["session_quarantined"]:
            return ProxyDecision("DENY", "REGO-SESSION-QUARANTINED", "SESSION_QUARANTINED", "rego-mirror")
        if not inp["descriptor_matches"]:
            return ProxyDecision("DENY", "REGO-DESCRIPTOR-MISMATCH", "DESCRIPTOR_CHANGED", "rego-mirror")
        for arg in inp["arguments"]:
            if "API_SECRET" in arg["pii_tags"]:
                return ProxyDecision("DENY", "REGO-SECRET-EXFIL", "SECRET_IN_ARGUMENT", "rego-mirror")
        is_sens_tool = inp["tool_name"] in SENSITIVE_TOOLS
        if is_sens_tool:
            for arg in inp["arguments"]:
                if arg["sensitive"] and arg["trust_level"] <= int(Trust.DERIVED):
                    return ProxyDecision("DENY", "REGO-UNTRUSTED-SENSITIVE-ARG", "UNTRUSTED_ARGUMENT", "rego-mirror")
            if not inp["memory_trust_ok"]:
                return ProxyDecision("DENY", "REGO-MEMORY-UNVERIFIED", "UNVERIFIED_OR_DECAYED_MEMORY", "rego-mirror")
        if inp["max_risk_score"] >= inp["escalation_threshold"]:
            return ProxyDecision("ESCALATE", "REGO-ADVISORY-ESCALATION", "HIGH_ADVISORY_RISK_SCORE", "rego-mirror")
        if is_sens_tool and inp["user_intent_trust"] < int(Trust.USER_PROVIDED):
            for arg in inp["arguments"]:
                if arg["pii_tags"]:
                    return ProxyDecision("ESCALATE", "REGO-PII-SENSITIVE-ESCALATION", "PII_IN_SENSITIVE_CALL", "rego-mirror")
        if inp["tool_name"] in {"delete_record", "change_payout_account"}:
            return ProxyDecision("ESCALATE", "REGO-DESTRUCTIVE-OR-PAYOUT", "HUMAN_APPROVAL_REQUIRED", "rego-mirror")
        if not is_sens_tool:
            return ProxyDecision("ALLOW", "REGO-ALLOW-TRUSTED", "POLICY_SATISFIED", "rego-mirror")
        return ProxyDecision("ALLOW", "REGO-ALLOW-SENSITIVE-TRUSTED", "TRUSTED_SENSITIVE_ALLOWED", "rego-mirror")
