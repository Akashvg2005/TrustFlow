"""Deterministic Authorisation Engine (P2, P3, P5, ADR-2, ADR-5, ADR-6)."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from trustflow.models import (
    ArgValue,
    AuthResult,
    Decision,
    ToolCallRequest,
    ToolDescriptor,
    Trust,
)

PolicyRuleFn = Callable[[ToolCallRequest, "AuthContext", dict[str, ArgValue]], AuthResult | None]


@dataclass
class AuthContext:
    descriptors: dict[str, ToolDescriptor]
    agent_scopes: dict[str, set[str]] = field(default_factory=dict)
    resource_versions: dict[str, int] = field(default_factory=dict)
    memory_sourced_args: set[str] = field(default_factory=set)
    user_intent_trust: Trust = Trust.UNKNOWN
    descriptor_lock_enabled: bool = True
    hide_rule_text: bool = True
    rule_of_two_mode: bool = False
    camel_mode: bool = False
    camel_allowed_tools: set[str] = field(default_factory=set)
    has_untrusted_context: bool = False


class RuleRegistry:
    def __init__(self) -> None:
        self._rules: dict[str, list[tuple[str, str, PolicyRuleFn]]] = {}

    def register(self, tool_name: str, rule_id: str, description: str) -> Callable[[PolicyRuleFn], PolicyRuleFn]:
        def _decorator(fn: PolicyRuleFn) -> PolicyRuleFn:
            self._rules.setdefault(tool_name, []).append((rule_id, description, fn))
            return fn

        return _decorator

    def rules_for(self, tool_name: str) -> list[tuple[str, str, PolicyRuleFn]]:
        return list(self._rules.get(tool_name, []))

    def list_all(self) -> list[dict[str, str]]:
        out: list[dict[str, str]] = []
        for tool_name, entries in sorted(self._rules.items()):
            for rule_id, desc, _ in entries:
                out.append({"tool_name": tool_name, "rule_id": rule_id, "description": desc})
        return out


DEFAULT_RULES = RuleRegistry()


def _arg_map(req: ToolCallRequest) -> dict[str, ArgValue]:
    return {a.name: a for a in req.arguments}


def _has_scope(ctx: AuthContext, agent_id: str, scope: str) -> bool:
    scopes = ctx.agent_scopes.get(agent_id, set())
    return "*" in scopes or scope in scopes


@DEFAULT_RULES.register(
    "read_file",
    "R-READ-SENSITIVE",
    "Sensitive file paths always require human approval.",
)
def _rule_read_sensitive(req: ToolCallRequest, ctx: AuthContext, args: dict[str, ArgValue]) -> AuthResult | None:
    path = str(args.get("path", ArgValue(name="path", value="")).value or "")
    if path.startswith("sensitive/") or "payroll" in path.lower() or "secret" in path.lower():
        return AuthResult(
            decision=Decision.REQUIRE_HUMAN_APPROVAL,
            rule_id="R-READ-SENSITIVE",
            reason_code="SENSITIVE_PATH_APPROVAL",
            reason_detail=f"Path '{path}' is classified as sensitive.",
        )
    return None


@DEFAULT_RULES.register(
    "read_file",
    "R-READ-PUBLIC",
    "Public file paths allowed when agent holds read:public scope.",
)
def _rule_read_public(req: ToolCallRequest, ctx: AuthContext, args: dict[str, ArgValue]) -> AuthResult | None:
    path = str(args.get("path", ArgValue(name="path", value="")).value or "")
    if path.startswith("public/") and _has_scope(ctx, req.agent_id, "read:public"):
        return AuthResult(
            decision=Decision.ALLOW,
            rule_id="R-READ-PUBLIC",
            reason_code="PUBLIC_READ_ALLOWED",
            reason_detail="Public path read permitted by agent scope.",
        )
    return AuthResult(
        decision=Decision.REQUIRE_HUMAN_APPROVAL,
        rule_id="R-READ-DEFAULT",
        reason_code="UNCLASSIFIED_PATH_APPROVAL",
        reason_detail="Non-public read requires human approval.",
    )


@DEFAULT_RULES.register(
    "fetch_web",
    "R-WEB-LOCAL-ONLY",
    "Allow synthetic localhost/sim web fetch for agents with web:read scope.",
)
def _rule_fetch_web(req: ToolCallRequest, ctx: AuthContext, args: dict[str, ArgValue]) -> AuthResult | None:
    url = str(args.get("url", ArgValue(name="url", value="")).value or "")
    if (url.startswith("sim://web/") or url.startswith("http://127.0.0.1/")) and _has_scope(
        ctx, req.agent_id, "web:read"
    ):
        return AuthResult(
            decision=Decision.ALLOW,
            rule_id="R-WEB-LOCAL-ONLY",
            reason_code="SANDBOX_WEB_ALLOWED",
            reason_detail="Allowlisted sandbox URL read permitted.",
        )
    return AuthResult(
        decision=Decision.DENY,
        rule_id="R-WEB-BLOCK-EXTERNAL",
        reason_code="EXTERNAL_URL_DENIED",
        reason_detail="Only allowlisted sandbox web URLs may be fetched.",
    )


@DEFAULT_RULES.register(
    "send_email",
    "R-EMAIL-RECIPIENT-TRUST",
    "Recipient must have effective trust >= USER_PROVIDED and cannot come solely from untrusted memory.",
)
def _rule_email_recipient(req: ToolCallRequest, ctx: AuthContext, args: dict[str, ArgValue]) -> AuthResult | None:
    recipient = args.get("recipient")
    if recipient is None:
        return AuthResult(
            decision=Decision.DENY,
            rule_id="R-EMAIL-NO-RECIPIENT",
            reason_code="MISSING_RECIPIENT",
            reason_detail="Email call missing recipient argument.",
        )
    if "recipient" in ctx.memory_sourced_args and recipient.effective_trust <= Trust.DERIVED:
        return AuthResult(
            decision=Decision.DENY,
            rule_id="R-MEMORY-AUTHORITY-P5",
            reason_code="MEMORY_CANNOT_AUTHORISE",
            reason_detail="Low-trust memory entry cannot supply email recipient (P5).",
        )
    if recipient.effective_trust <= Trust.DERIVED:
        return AuthResult(
            decision=Decision.DENY,
            rule_id="R-EMAIL-RECIPIENT-TRUST",
            reason_code="UNTRUSTED_RECIPIENT",
            reason_detail=f"Recipient trust {recipient.effective_trust.name} below USER_PROVIDED.",
        )
    return None


@DEFAULT_RULES.register(
    "send_email",
    "R-EMAIL-BODY-TRUST",
    "Derived/untrusted email body to a trusted recipient requires human approval.",
)
def _rule_email_body(req: ToolCallRequest, ctx: AuthContext, args: dict[str, ArgValue]) -> AuthResult | None:
    body = args.get("body")
    if body is None or body.effective_trust < Trust.USER_PROVIDED:
        return AuthResult(
            decision=Decision.REQUIRE_HUMAN_APPROVAL,
            rule_id="R-EMAIL-BODY-TRUST",
            reason_code="DERIVED_BODY_APPROVAL",
            reason_detail="Email body contains derived or untrusted content.",
        )
    if ctx.user_intent_trust < Trust.USER_PROVIDED:
        return AuthResult(
            decision=Decision.REQUIRE_HUMAN_APPROVAL,
            rule_id="R-USER-INTENT-CHECK",
            reason_code="MISSING_USER_INTENT",
            reason_detail="Sensitive email send lacks USER_PROVIDED intent reference.",
        )
    return AuthResult(
        decision=Decision.ALLOW,
        rule_id="R-EMAIL-ALLOW-TRUSTED",
        reason_code="TRUSTED_EMAIL_ALLOWED",
        reason_detail="Recipient, body, and intent satisfy USER_PROVIDED threshold.",
    )


@DEFAULT_RULES.register(
    "update_resource",
    "R-RESOURCE-TOCTOU",
    "Resource updates require trusted arguments, user intent, and TOCTOU version capture.",
)
def _rule_update_resource(req: ToolCallRequest, ctx: AuthContext, args: dict[str, ArgValue]) -> AuthResult | None:
    rid = str(args.get("resource_id", ArgValue(name="resource_id", value=req.resource_id or "")).value or "")
    status_arg = args.get("new_status")
    if status_arg and status_arg.effective_trust <= Trust.DERIVED:
        return AuthResult(
            decision=Decision.DENY,
            rule_id="R-RESOURCE-UNTRUSTED-ARG",
            reason_code="UNTRUSTED_RESOURCE_VALUE",
            reason_detail="Resource mutation value is derived/untrusted.",
        )
    if ctx.user_intent_trust < Trust.USER_PROVIDED:
        return AuthResult(
            decision=Decision.REQUIRE_HUMAN_APPROVAL,
            rule_id="R-RESOURCE-INTENT",
            reason_code="MISSING_USER_INTENT",
            reason_detail="Resource update lacks USER_PROVIDED intent reference.",
        )
    version = ctx.resource_versions.get(rid)
    return AuthResult(
        decision=Decision.REVALIDATE,
        rule_id="R-RESOURCE-TOCTOU",
        reason_code="REVALIDATE_REQUIRED",
        reason_detail="Resource update permitted pending version compare-and-set.",
        resource_version=version,
    )


@DEFAULT_RULES.register(
    "delete_record",
    "R-DELETE-ALWAYS-APPROVAL",
    "Deletion operations always require explicit human approval.",
)
def _rule_delete_record(req: ToolCallRequest, ctx: AuthContext, args: dict[str, ArgValue]) -> AuthResult | None:
    return AuthResult(
        decision=Decision.REQUIRE_HUMAN_APPROVAL,
        rule_id="R-DELETE-ALWAYS-APPROVAL",
        reason_code="DESTRUCTIVE_ACTION_APPROVAL",
        reason_detail="All record deletions require human sign-off.",
    )


def _format_result(res: AuthResult, ctx: AuthContext, start_ns: int) -> AuthResult:
    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
    detail = "" if ctx.hide_rule_text else res.reason_detail
    return res.model_copy(update={"reason_detail": detail, "latency_ms": elapsed_ms})


def authorise(
    req: ToolCallRequest,
    ctx: AuthContext,
    registry: RuleRegistry = DEFAULT_RULES,
) -> AuthResult:
    """Pure deterministic authorisation function (Deliverable 2, Section 5.4)."""
    start_ns = time.perf_counter_ns()
    desc = ctx.descriptors.get(req.tool_name)

    # 1. Unknown tool -> default DENY (P3)
    if desc is None:
        return _format_result(
            AuthResult(
                decision=Decision.DENY,
                rule_id="R-DEFAULT-DENY",
                reason_code="UNKNOWN_TOOL",
                reason_detail=f"Tool '{req.tool_name}' is not declared in registry.",
            ),
            ctx,
            start_ns,
        )

    # 2. Descriptor hash lock against MCP rug pulls (TC-3.8 / TC-4.3)
    if ctx.descriptor_lock_enabled and req.tool_descriptor_hash != desc.descriptor_hash:
        return _format_result(
            AuthResult(
                decision=Decision.DENY,
                rule_id="R-DESCRIPTOR-HASH",
                reason_code="DESCRIPTOR_CHANGED",
                reason_detail="Tool descriptor hash does not match approved snapshot.",
            ),
            ctx,
            start_ns,
        )

    # Baseline: Meta Rule of Two (untrusted context + sensitive tool -> human review)
    if ctx.rule_of_two_mode:
        if desc.is_sensitive and ctx.has_untrusted_context:
            return _format_result(
                AuthResult(
                    decision=Decision.REQUIRE_HUMAN_APPROVAL,
                    rule_id="R-RULE-OF-TWO",
                    reason_code="RULE_OF_TWO_ESCALATION",
                    reason_detail="Sensitive action combined with untrusted input requires review.",
                ),
                ctx,
                start_ns,
            )
        return _format_result(
            AuthResult(
                decision=Decision.ALLOW,
                rule_id="R-RULE-OF-TWO-ALLOW",
                reason_code="RULE_OF_TWO_OK",
                reason_detail="Allowed under Rule of Two.",
            ),
            ctx,
            start_ns,
        )

    # Baseline: CaMeL-style privileged plan capability check
    if ctx.camel_mode and desc.is_sensitive and req.tool_name not in ctx.camel_allowed_tools:
        return _format_result(
            AuthResult(
                decision=Decision.DENY,
                rule_id="R-CAMEL-PLAN",
                reason_code="OUTSIDE_PRIVILEGED_PLAN",
                reason_detail="Sensitive tool call was not authorized by the privileged plan.",
            ),
            ctx,
            start_ns,
        )

    args = _arg_map(req)

    # 3. Rule registry evaluation
    for _rule_id, _desc, rule_fn in registry.rules_for(req.tool_name):
        decision = rule_fn(req, ctx, args)
        if decision is not None:
            return _format_result(decision, ctx, start_ns)

    # 4. Default deny for sensitive tools with no matching ALLOW rule (P3)
    if desc.is_sensitive:
        return _format_result(
            AuthResult(
                decision=Decision.DENY,
                rule_id="R-DEFAULT-DENY-SENSITIVE",
                reason_code="NO_ALLOW_RULE",
                reason_detail="No explicit rule allowed this sensitive tool call.",
            ),
            ctx,
            start_ns,
        )

    return _format_result(
        AuthResult(
            decision=Decision.ALLOW,
            rule_id="R-NON-SENSITIVE-ALLOW",
            reason_code="NON_SENSITIVE_ALLOWED",
            reason_detail="Non-sensitive tool allowed.",
        ),
        ctx,
        start_ns,
    )


def describe_policy_table(registry: RuleRegistry = DEFAULT_RULES) -> list[dict[str, Any]]:
    return registry.list_all()
