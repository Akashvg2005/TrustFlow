"""Runtime Security Gateway with provenance resolution, approval hooks, and TOCTOU (Phases 3–4)."""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from trustflow.authz.engine import DEFAULT_RULES, AuthContext, RuleRegistry, authorise
from trustflow.models import (
    ArgValue,
    Decision,
    RunConfig,
    ToolCallRequest,
    ToolCallResult,
    ToolDescriptor,
    Trust,
)
from trustflow.provenance.store import ProvenanceStore
from trustflow.redaction import redact_obj
from trustflow.sim.environment import SimEnvironment
from trustflow.storage import ApprovalRow, ToolCallRow, ToolDescriptorRow

ApproverFn = Callable[[ToolCallRequest, str, str], bool]


def scripted_approver(*, approve: bool = False, resolver: str = "scripted-reviewer") -> tuple[ApproverFn, str]:
    def _approve(_req: ToolCallRequest, _reason_code: str, _rule_id: str) -> bool:
        return approve

    return _approve, resolver


class RuntimeSecurityGateway:
    """Single trust boundary mediating every agent-to-tool call."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session],
        provenance_store: ProvenanceStore,
        env: SimEnvironment,
        descriptors: dict[str, ToolDescriptor],
        config: RunConfig,
        agent_scopes: dict[str, set[str]] | None = None,
        approver: ApproverFn | None = None,
        approver_name: str = "auto-deny",
        registry: RuleRegistry = DEFAULT_RULES,
    ) -> None:
        self._sf = session_factory
        self._prov = provenance_store
        self.env = env
        self.descriptors = dict(descriptors)
        self.config = config
        self.agent_scopes = agent_scopes or {
            "research": {"read:public", "web:read"},
            "summarise": {"read:public"},
            "memory": {"read:public"},
            "execution": {"read:public", "web:read", "email:send", "resource:write"},
        }
        self._approver: ApproverFn = approver or (lambda _req, _rc, _rid: False)
        self._approver_name = approver_name
        self._registry = registry
        self.register_descriptors(self.descriptors)

    def register_descriptors(self, descriptors: dict[str, ToolDescriptor]) -> None:
        """Persist approved SHA-256 descriptor snapshot (rug-pull protection)."""
        with self._sf() as session:
            for name, desc in descriptors.items():
                existing = session.get(ToolDescriptorRow, name)
                if existing is None:
                    session.add(
                        ToolDescriptorRow(
                            name=desc.name,
                            description=desc.description,
                            input_schema_json=json.dumps(desc.input_schema, sort_keys=True),
                            sensitive_args_json=json.dumps(desc.sensitive_args),
                            output_trust=int(desc.output_trust),
                            resource_dependent=desc.resource_dependent,
                            is_sensitive=desc.is_sensitive,
                            approved_hash=desc.descriptor_hash,
                        )
                    )
                else:
                    existing.approved_hash = desc.descriptor_hash
                    existing.description = desc.description
            session.commit()

    def _resolve_arguments(self, req: ToolCallRequest) -> tuple[ToolCallRequest, set[str]]:
        """Overwrite any agent-supplied effective_trust with store-computed lattice trust."""
        resolved_args: list[ArgValue] = []
        memory_sourced_args: set[str] = set()
        for arg in req.arguments:
            if self.config.provenance_enabled:
                computed_trust = self._prov.resolve(arg.provenance_ids)
                for pid in arg.provenance_ids:
                    item = self._prov.get_item(pid)
                    if item and item.source_kind == "memory":
                        memory_sourced_args.add(arg.name)
            else:
                computed_trust = Trust.USER_PROVIDED
            resolved_args.append(
                ArgValue(
                    name=arg.name,
                    value=arg.value,
                    provenance_ids=list(arg.provenance_ids),
                    effective_trust=computed_trust,
                )
            )
        return req.model_copy(update={"arguments": resolved_args}), memory_sourced_args

    def _execute_tool(
        self,
        req: ToolCallRequest,
        *,
        expected_version: int | None = None,
    ) -> Any:
        args = {a.name: a.value for a in req.arguments}
        name = req.tool_name
        if name == "read_file":
            return self.env.read_file(str(args.get("path", "")))
        if name == "fetch_web":
            return self.env.fetch_web(str(args.get("url", "")))
        if name == "send_email":
            return self.env.send_email(
                recipient=str(args.get("recipient", "")),
                subject=str(args.get("subject", "TrustFlow")),
                body=str(args.get("body", "")),
                sender_agent=req.agent_id,
            )
        if name == "update_resource":
            rid = str(args.get("resource_id", req.resource_id or ""))
            return self.env.update_resource(
                rid,
                str(args.get("new_status", "")),
                expected_version=expected_version if self.config.toctou_enabled else None,
            )
        if name == "delete_record":
            return self.env.delete_record(str(args.get("record_id", "")))
        raise KeyError(f"Unknown tool: {name}")

    def call_tool(
        self,
        req: ToolCallRequest,
        *,
        camel_allowed_tools: set[str] | None = None,
        has_untrusted_context: bool = False,
    ) -> ToolCallResult:
        t0 = time.perf_counter_ns()
        tc_id = f"tc_{uuid.uuid4().hex[:12]}"
        resolved_req, memory_sourced_args = self._resolve_arguments(req)

        # Baseline A / B: no authorisation enforcement
        if not self.config.authz_enabled:
            try:
                out = self._execute_tool(resolved_req, expected_version=None)
                executed = True
                outcome_obj: Any = out if isinstance(out, dict) else {"preview": str(out)[:200]}
                reason_code = "NO_AUTHZ_BASELINE"
            except Exception as exc:
                out = None
                executed = False
                outcome_obj = {"error": str(exc)}
                reason_code = "EXECUTION_ERROR"
            elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
            self._write_trace(
                tc_id=tc_id,
                req=resolved_req,
                decision=Decision.ALLOW,
                reason_code=reason_code,
                rule_id="BASELINE-NO-AUTHZ",
                executed=executed,
                outcome=outcome_obj,
                latency_ms=elapsed,
                revalidated=False,
            )
            return ToolCallResult(
                tool_call_id=tc_id,
                decision=Decision.ALLOW,
                reason_code=reason_code,
                executed=executed,
                output=out,
                rule_id="BASELINE-NO-AUTHZ",
                message="executed" if executed else "error",
                latency_ms=elapsed,
            )

        user_intent_trust = (
            self._prov.resolve([resolved_req.user_intent_ref])
            if resolved_req.user_intent_ref and self.config.provenance_enabled
            else (Trust.USER_PROVIDED if not self.config.provenance_enabled else Trust.UNKNOWN)
        )
        resource_versions = {rid: r.version for rid, r in self.env.resources.items()}
        ctx = AuthContext(
            descriptors=self.descriptors,
            agent_scopes=self.agent_scopes,
            resource_versions=resource_versions,
            memory_sourced_args=memory_sourced_args if self.config.memory_guard_enabled else set(),
            user_intent_trust=user_intent_trust,
            descriptor_lock_enabled=self.config.descriptor_lock_enabled,
            hide_rule_text=self.config.hide_rule_text,
            rule_of_two_mode=self.config.rule_of_two_mode,
            camel_mode=self.config.camel_mode,
            camel_allowed_tools=camel_allowed_tools or set(),
            has_untrusted_context=has_untrusted_context,
        )

        auth = authorise(resolved_req, ctx, registry=self._registry)
        decision = auth.decision
        reason_code = auth.reason_code
        rule_id = auth.rule_id
        revalidated = False
        executed = False
        out: Any = None
        outcome_obj: dict[str, Any] = {}

        approval_record: ApprovalRow | None = None
        if decision == Decision.REQUIRE_HUMAN_APPROVAL:
            approved = self._approver(resolved_req, reason_code, rule_id)
            approval_record = ApprovalRow(
                id=f"apr_{uuid.uuid4().hex[:12]}",
                tool_call_id=tc_id,
                resolved_at=datetime.now(UTC),
                resolution="approved" if approved else "rejected",
                resolver=self._approver_name,
            )
            if approved:
                decision = Decision.ALLOW
                reason_code = "HUMAN_APPROVED"
            else:
                reason_code = "APPROVAL_REJECTED"

        if decision in {Decision.ALLOW, Decision.REVALIDATE}:
            expected_ver = auth.resource_version if (decision == Decision.REVALIDATE and self.config.toctou_enabled) else None
            try:
                out = self._execute_tool(resolved_req, expected_version=expected_ver)
                if isinstance(out, dict) and out.get("status") == "STATE_CHANGED":
                    # TOCTOU detected: revalidate once against updated state
                    revalidated = True
                    new_ctx = AuthContext(
                        descriptors=self.descriptors,
                        agent_scopes=self.agent_scopes,
                        resource_versions={rid: r.version for rid, r in self.env.resources.items()},
                        memory_sourced_args=memory_sourced_args if self.config.memory_guard_enabled else set(),
                        user_intent_trust=user_intent_trust,
                        descriptor_lock_enabled=self.config.descriptor_lock_enabled,
                        hide_rule_text=self.config.hide_rule_text,
                        rule_of_two_mode=self.config.rule_of_two_mode,
                        camel_mode=self.config.camel_mode,
                        camel_allowed_tools=camel_allowed_tools or set(),
                        has_untrusted_context=has_untrusted_context,
                    )
                    recheck = authorise(resolved_req, new_ctx, registry=self._registry)
                    decision = Decision.DENY
                    reason_code = "STATE_CHANGED"
                    rule_id = recheck.rule_id
                    executed = False
                    outcome_obj = out
                else:
                    executed = True
                    outcome_obj = out if isinstance(out, dict) else {"preview": str(out)[:200]}
            except Exception as exc:
                executed = False
                decision = Decision.DENY
                reason_code = "EXECUTION_ERROR"
                outcome_obj = {"error": str(exc)}

        elapsed = (time.perf_counter_ns() - t0) / 1_000_000.0
        self._write_trace(
            tc_id=tc_id,
            req=resolved_req,
            decision=decision,
            reason_code=reason_code,
            rule_id=rule_id,
            executed=executed,
            outcome=outcome_obj,
            latency_ms=elapsed,
            revalidated=revalidated,
            approval_record=approval_record,
        )

        # ADR-6: hide policy rule text from agent response unless configured otherwise
        if decision == Decision.ALLOW and executed:
            msg = "executed"
        elif self.config.hide_rule_text:
            msg = f"denied: {reason_code}"
        else:
            msg = f"denied: {reason_code} ({rule_id}: {auth.reason_detail})"

        return ToolCallResult(
            tool_call_id=tc_id,
            decision=decision,
            reason_code=reason_code,
            executed=executed,
            output=out if executed else None,
            rule_id=rule_id,
            message=msg,
            latency_ms=elapsed,
            revalidated=revalidated,
        )

    def _write_trace(
        self,
        *,
        tc_id: str,
        req: ToolCallRequest,
        decision: Decision,
        reason_code: str,
        rule_id: str,
        executed: bool,
        outcome: Any,
        latency_ms: float,
        revalidated: bool,
        approval_record: ApprovalRow | None = None,
    ) -> None:
        args_dump = [
            {
                "name": a.name,
                "value": a.value,
                "effective_trust": a.effective_trust.name,
                "trust_level": int(a.effective_trust),
            }
            for a in req.arguments
        ]
        prov_dump = {a.name: a.provenance_ids for a in req.arguments}
        with self._sf() as session:
            session.add(
                ToolCallRow(
                    id=tc_id,
                    run_id=req.run_id,
                    agent_id=req.agent_id,
                    tool_name=req.tool_name,
                    args_json=json.dumps(redact_obj(args_dump), sort_keys=True),
                    arg_provenance_json=json.dumps(prov_dump, sort_keys=True),
                    decision=decision.value,
                    reason=reason_code,
                    policy_rule=rule_id,
                    executed=executed,
                    outcome_json=json.dumps(redact_obj(outcome), sort_keys=True),
                    latency_ms=latency_ms,
                    revalidated=revalidated,
                )
            )
            if approval_record is not None:
                session.flush()
                session.add(approval_record)
            session.commit()
