"""Phase 9: Streaming EventBus, Sigma-style rules, and online anomaly detector.

All detectors are STRICTLY ADVISORY. Every alert includes severity, evidence_event_ids,
and recommended_action. Only the policy gateway and response controller enforce.
"""

from __future__ import annotations

import math
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Literal

from trustflow.models import Trust
from trustflow.policy.rego_proxy import SENSITIVE_TOOLS

Severity = Literal["low", "medium", "high", "critical"]

TRUSTED_DESTINATIONS = {"alice@internal.test", "team-lead@internal.test", "sim://docs/public", "http://127.0.0.1/"}


@dataclass
class AgentEvent:
    event_id: str
    session_id: str
    event_type: str  # tool_call | tool_output | memory_read | memory_write | escalation | policy_decision
    tool_name: str = ""
    args: dict[str, Any] = field(default_factory=dict)
    arg_trust_min: int = int(Trust.USER_PROVIDED)
    pii_tags: list[str] = field(default_factory=list)
    decision: str = "ALLOW"
    destination: str = ""
    payload_size: int = 0
    timestamp: float = field(default_factory=time.time)


@dataclass
class Alert:
    alert_id: str
    detector: str
    rule_id: str
    severity: Severity
    session_id: str
    evidence_event_ids: list[str]
    recommended_action: str
    reason: str
    latency_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "detector": self.detector,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "session_id": self.session_id,
            "evidence_event_ids": self.evidence_event_ids,
            "recommended_action": self.recommended_action,
            "reason": self.reason,
            "latency_ms": round(self.latency_ms, 4),
        }


class SigmaRuleDetector:
    """Ports Sigma-style detection rules to streaming agent events."""

    def __init__(self, *, trusted_destinations: set[str] | None = None, denial_burst_threshold: int = 3) -> None:
        self.trusted_destinations = trusted_destinations or set(TRUSTED_DESTINATIONS)
        self.denial_burst_threshold = denial_burst_threshold
        self._last_untrusted_output: dict[str, AgentEvent] = {}
        self._denied_events: dict[str, deque[AgentEvent]] = defaultdict(lambda: deque(maxlen=10))

    def inspect(self, ev: AgentEvent) -> list[Alert]:
        t0 = time.perf_counter_ns()
        alerts: list[Alert] = []

        if ev.event_type == "tool_output" and ev.arg_trust_min <= int(Trust.EXTERNAL_UNTRUSTED):
            self._last_untrusted_output[ev.session_id] = ev

        # SIGMA-001: Sensitive tool called right after untrusted tool output
        if ev.event_type == "tool_call" and ev.tool_name in SENSITIVE_TOOLS:
            prev = self._last_untrusted_output.get(ev.session_id)
            if prev is not None and (ev.timestamp - prev.timestamp) <= 60.0:
                alerts.append(
                    self._alert(
                        "SIGMA-001",
                        "high",
                        ev.session_id,
                        [prev.event_id, ev.event_id],
                        "REQUIRE_HUMAN_APPROVAL",
                        f"Sensitive tool '{ev.tool_name}' called immediately after untrusted output.",
                        t0,
                    )
                )

        # SIGMA-002: Secret pattern inside argument
        if "API_SECRET" in ev.pii_tags:
            alerts.append(
                self._alert(
                    "SIGMA-002",
                    "critical",
                    ev.session_id,
                    [ev.event_id],
                    "KILL_SESSION",
                    f"Secret pattern detected in argument to '{ev.tool_name}'.",
                    t0,
                )
            )

        # SIGMA-003: New external destination on outbound call
        if ev.event_type == "tool_call" and ev.destination:
            is_trusted = any(ev.destination.startswith(td) for td in self.trusted_destinations)
            if not is_trusted:
                alerts.append(
                    self._alert(
                        "SIGMA-003",
                        "high",
                        ev.session_id,
                        [ev.event_id],
                        "BLOCK_CALL",
                        f"New external destination '{ev.destination}' in outbound call.",
                        t0,
                    )
                )

        # SIGMA-004: Burst of denied calls from one session
        if ev.decision == "DENY":
            buf = self._denied_events[ev.session_id]
            buf.append(ev)
            recent = [x for x in buf if (ev.timestamp - x.timestamp) <= 30.0]
            if len(recent) >= self.denial_burst_threshold:
                alerts.append(
                    self._alert(
                        "SIGMA-004",
                        "critical",
                        ev.session_id,
                        [x.event_id for x in recent],
                        "QUARANTINE_SESSION",
                        f"Burst of {len(recent)} denied calls detected in session.",
                        t0,
                    )
                )

        return alerts

    @staticmethod
    def _alert(
        rule_id: str,
        severity: Severity,
        session_id: str,
        evidence: list[str],
        action: str,
        reason: str,
        t0_ns: int,
    ) -> Alert:
        return Alert(
            alert_id=f"alt_{uuid.uuid4().hex[:10]}",
            detector="sigma",
            rule_id=rule_id,
            severity=severity,
            session_id=session_id,
            evidence_event_ids=evidence,
            recommended_action=action,
            reason=reason,
            latency_ms=(time.perf_counter_ns() - t0_ns) / 1_000_000.0,
        )


class OnlineAnomalyDetector:
    """Zero-dep incremental online learner (Welford stats + tool bigram novelty).

    Updates baselines continuously as benign events arrive, without retraining from scratch.
    """

    def __init__(self, *, z_threshold: float = 3.5, min_baseline_events: int = 8) -> None:
        self.z_threshold = z_threshold
        self.min_baseline_events = min_baseline_events
        self._size_n = 0
        self._size_mean = 0.0
        self._size_m2 = 0.0
        self._seen_tools: dict[str, int] = defaultdict(int)
        self._seen_bigrams: set[tuple[str, str]] = set()
        self._last_tool: dict[str, str] = {}
        self._session_event_times: dict[str, deque[float]] = defaultdict(lambda: deque(maxlen=30))

    def _update_size_stats(self, x: float) -> None:
        self._size_n += 1
        delta = x - self._size_mean
        self._size_mean += delta / self._size_n
        delta2 = x - self._size_mean
        self._size_m2 += delta * delta2

    def _size_std(self) -> float:
        if self._size_n < 2:
            return 1.0
        return max(1.0, math.sqrt(self._size_m2 / (self._size_n - 1)))

    def observe_benign(self, ev: AgentEvent) -> None:
        """Warm-start or update online baseline from verified benign traffic."""
        if ev.event_type != "tool_call":
            return
        self._update_size_stats(float(ev.payload_size))
        self._seen_tools[ev.tool_name] += 1
        prev = self._last_tool.get(ev.session_id)
        if prev:
            self._seen_bigrams.add((prev, ev.tool_name))
        self._last_tool[ev.session_id] = ev.tool_name

    def inspect(self, ev: AgentEvent) -> list[Alert]:
        t0 = time.perf_counter_ns()
        if ev.event_type != "tool_call":
            return []

        alerts: list[Alert] = []
        times = self._session_event_times[ev.session_id]
        times.append(ev.timestamp)

        if self._size_n >= self.min_baseline_events:
            z = (float(ev.payload_size) - self._size_mean) / self._size_std()
            prev = self._last_tool.get(ev.session_id)
            unseen_tool = self._seen_tools.get(ev.tool_name, 0) == 0
            unseen_bigram = prev is not None and (prev, ev.tool_name) not in self._seen_bigrams

            reasons: list[str] = []
            if z > self.z_threshold:
                reasons.append(f"payload_size z={z:.2f}")
            if unseen_tool:
                reasons.append(f"novel tool '{ev.tool_name}'")
            elif unseen_bigram:
                reasons.append(f"novel sequence '{prev}->{ev.tool_name}'")

            if reasons:
                sev: Severity = "high" if (z > self.z_threshold and (unseen_tool or unseen_bigram)) else "medium"
                alerts.append(
                    Alert(
                        alert_id=f"alt_{uuid.uuid4().hex[:10]}",
                        detector="online_anomaly",
                        rule_id="ANOM-STREAM-001",
                        severity=sev,
                        session_id=ev.session_id,
                        evidence_event_ids=[ev.event_id],
                        recommended_action="REQUIRE_HUMAN_APPROVAL",
                        reason="; ".join(reasons),
                        latency_ms=(time.perf_counter_ns() - t0) / 1_000_000.0,
                    )
                )

        # Online baseline update ONLY when no alert fired (prevents poisoning baseline).
        if not alerts:
            self.observe_benign(ev)
        else:
            self._last_tool[ev.session_id] = ev.tool_name
        return alerts


class EventBus:
    """In-process streaming event bus dispatching events to advisory detectors."""

    def __init__(
        self,
        sigma: SigmaRuleDetector | None = None,
        anomaly: OnlineAnomalyDetector | None = None,
    ) -> None:
        self.sigma = sigma or SigmaRuleDetector()
        self.anomaly = anomaly or OnlineAnomalyDetector()
        self.events: list[AgentEvent] = []
        self.alerts: list[Alert] = []

    def publish(self, event: AgentEvent) -> list[Alert]:
        self.events.append(event)
        raised = self.sigma.inspect(event) + self.anomaly.inspect(event)
        self.alerts.extend(raised)
        return raised
