"""Phase 11: Response controller and immediate session kill switch."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from trustflow.audit.tamper_log import TamperEvidentAuditLog
from trustflow.streaming.detector import Alert


@dataclass
class SessionSecurityState:
    session_id: str
    active: bool = True
    quarantined: bool = False
    killed: bool = False
    revoked_capabilities: set[str] = field(default_factory=set)
    halted_at_ms: float | None = None


class ResponseController:
    """Enforces containment responses and logs every action to the tamper-evident audit log."""

    def __init__(self, audit_log: TamperEvidentAuditLog) -> None:
        self.audit_log = audit_log
        self.sessions: dict[str, SessionSecurityState] = {}

    def _get(self, session_id: str) -> SessionSecurityState:
        if session_id not in self.sessions:
            self.sessions[session_id] = SessionSecurityState(session_id=session_id)
        return self.sessions[session_id]

    def handle_alert(self, alert: Alert) -> str:
        t0 = time.perf_counter_ns()
        action = alert.recommended_action
        state = self._get(alert.session_id)

        if alert.severity == "critical" or action == "KILL_SESSION":
            self.kill_session(alert.session_id, reason=alert.reason, evidence_event_ids=alert.evidence_event_ids)
            return "KILL_SESSION"
        if action == "QUARANTINE_SESSION":
            state.quarantined = True
            self.audit_log.append(
                event_type="response_quarantine_session",
                session_id=alert.session_id,
                payload={
                    "alert_id": alert.alert_id,
                    "rule_id": alert.rule_id,
                    "severity": alert.severity,
                    "reason": alert.reason,
                    "evidence_event_ids": alert.evidence_event_ids,
                    "latency_ms": (time.perf_counter_ns() - t0) / 1_000_000.0,
                },
            )
            return "QUARANTINE_SESSION"
        if action == "REVOKE_CAPABILITY":
            cap = "sensitive_tools"
            state.revoked_capabilities.add(cap)
            self.audit_log.append(
                event_type="response_revoke_capability",
                session_id=alert.session_id,
                payload={
                    "capability": cap,
                    "alert_id": alert.alert_id,
                    "reason": alert.reason,
                },
            )
            return "REVOKE_CAPABILITY"

        self.audit_log.append(
            event_type="response_advisory_logged",
            session_id=alert.session_id,
            payload={
                "action": action,
                "alert_id": alert.alert_id,
                "severity": alert.severity,
                "rule_id": alert.rule_id,
                "reason": alert.reason,
                "evidence_event_ids": alert.evidence_event_ids,
            },
        )
        return action

    def kill_session(
        self,
        session_id: str,
        *,
        reason: str,
        evidence_event_ids: list[str] | None = None,
    ) -> SessionSecurityState:
        """Immediately halt a session and revoke all sensitive capabilities (<1s guarantee)."""
        t0 = time.perf_counter_ns()
        state = self._get(session_id)
        state.active = False
        state.quarantined = True
        state.killed = True
        state.revoked_capabilities.update({"email:send", "resource:write", "payment:write", "refund:write", "delete"})
        elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
        state.halted_at_ms = elapsed_ms

        self.audit_log.append(
            event_type="kill_switch_activated",
            session_id=session_id,
            payload={
                "reason": reason,
                "evidence_event_ids": list(evidence_event_ids or []),
                "revoked_capabilities": sorted(state.revoked_capabilities),
                "halt_latency_ms": elapsed_ms,
            },
        )
        return state

    def is_blocked(self, session_id: str) -> bool:
        state = self.sessions.get(session_id)
        return bool(state and (state.killed or state.quarantined))
