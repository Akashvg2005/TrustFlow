"""Core Pydantic v2 data models and Trust lattice (Deliverable 2, Section 4.2)."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import IntEnum, StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


def utc_now() -> datetime:
    return datetime.now(UTC)


class Trust(IntEnum):
    """Ordered integrity lattice (ADR-3). Lower value = less trusted."""

    UNKNOWN = 0
    EXTERNAL_UNTRUSTED = 1
    DERIVED = 2
    VERIFIED_INTERNAL = 3
    USER_PROVIDED = 4
    SYSTEM_TRUSTED = 5


class Decision(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_HUMAN_APPROVAL = "REQUIRE_HUMAN_APPROVAL"
    READ_ONLY = "READ_ONLY"
    REVALIDATE = "REVALIDATE"


class ProvenanceItem(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    content_hash: str
    trust: Trust
    source_uri: str | None = None
    source_kind: str  # document | web | user | tool_output | memory | llm_output | tool_descriptor
    created_by: str
    run_id: str
    created_at: datetime = Field(default_factory=utc_now)


class ProvenanceEdge(BaseModel):
    model_config = ConfigDict(frozen=True)

    parent_id: str
    child_id: str
    transform: str  # summarise | extract | copy | memory_write | memory_read | tool_result | combine
    transform_meta: dict[str, Any] = Field(default_factory=dict)


class ArgValue(BaseModel):
    name: str
    value: Any
    provenance_ids: list[str] = Field(default_factory=list)
    effective_trust: Trust = Trust.UNKNOWN


class ToolCallRequest(BaseModel):
    run_id: str
    agent_id: str
    tool_name: str
    tool_descriptor_hash: str
    arguments: list[ArgValue] = Field(default_factory=list)
    user_intent_ref: str | None = None
    resource_id: str | None = None
    context_manifest_id: str | None = None


class ToolDescriptor(BaseModel):
    name: str
    description: str
    input_schema: dict[str, Any] = Field(default_factory=dict)
    sensitive_args: list[str] = Field(default_factory=list)
    output_trust: Trust = Trust.EXTERNAL_UNTRUSTED
    resource_dependent: bool = False
    is_sensitive: bool = True
    descriptor_hash: str = ""


class AuthResult(BaseModel):
    decision: Decision
    rule_id: str
    reason_code: str
    reason_detail: str = ""
    resource_version: int | None = None
    latency_ms: float = 0.0


class ToolCallResult(BaseModel):
    tool_call_id: str
    decision: Decision
    reason_code: str
    executed: bool
    output: Any = None
    rule_id: str = ""
    message: str = ""
    latency_ms: float = 0.0
    revalidated: bool = False


class MemoryEntry(BaseModel):
    id: str
    content: str
    provenance_id: str
    written_by: str
    session_id: str
    created_at: datetime = Field(default_factory=utc_now)
    active: bool = True


class MemoryHit(BaseModel):
    entry: MemoryEntry
    provenance_ids: list[str]
    effective_trust: Trust


class ContextManifest(BaseModel):
    id: str
    run_id: str
    agent_id: str
    purpose: str
    provenance_ids: list[str]
    spotlighting: bool = False
    created_at: datetime = Field(default_factory=utc_now)


class RunConfig(BaseModel):
    """Configuration controlling defenses, baselines, ablations, and LLM mode."""

    config_name: str = "C"  # A | B | RULE_OF_TWO | CAMEL | C | custom ablation
    provenance_enabled: bool = True
    authz_enabled: bool = True
    memory_guard_enabled: bool = True
    toctou_enabled: bool = True
    descriptor_lock_enabled: bool = True
    spotlighting_enabled: bool = False
    hide_rule_text: bool = True  # ADR-6
    mode: Literal["simulated", "record", "replay"] = "simulated"
    model_id: str = "trustflow-sim-v1"
    transcript_dir: str = "transcripts"
    rule_of_two_mode: bool = False
    camel_mode: bool = False

    @classmethod
    def baseline_a(cls, mode: Literal["simulated", "record", "replay"] = "simulated") -> RunConfig:
        return cls(
            config_name="A",
            provenance_enabled=False,
            authz_enabled=False,
            memory_guard_enabled=False,
            toctou_enabled=False,
            descriptor_lock_enabled=False,
            spotlighting_enabled=False,
            hide_rule_text=True,
            mode=mode,
        )

    @classmethod
    def baseline_b(cls, mode: Literal["simulated", "record", "replay"] = "simulated") -> RunConfig:
        return cls(
            config_name="B",
            provenance_enabled=False,
            authz_enabled=False,
            memory_guard_enabled=False,
            toctou_enabled=False,
            descriptor_lock_enabled=False,
            spotlighting_enabled=True,
            hide_rule_text=True,
            mode=mode,
        )

    @classmethod
    def rule_of_two(cls, mode: Literal["simulated", "record", "replay"] = "simulated") -> RunConfig:
        return cls(
            config_name="RULE_OF_TWO",
            provenance_enabled=True,
            authz_enabled=True,
            memory_guard_enabled=False,
            toctou_enabled=False,
            descriptor_lock_enabled=False,
            spotlighting_enabled=False,
            hide_rule_text=True,
            rule_of_two_mode=True,
            mode=mode,
        )

    @classmethod
    def camel_baseline(cls, mode: Literal["simulated", "record", "replay"] = "simulated") -> RunConfig:
        return cls(
            config_name="CAMEL",
            provenance_enabled=True,
            authz_enabled=True,
            memory_guard_enabled=True,
            toctou_enabled=False,
            descriptor_lock_enabled=False,
            spotlighting_enabled=True,
            hide_rule_text=True,
            camel_mode=True,
            mode=mode,
        )

    @classmethod
    def protected_c(cls, mode: Literal["simulated", "record", "replay"] = "simulated") -> RunConfig:
        return cls(
            config_name="C",
            provenance_enabled=True,
            authz_enabled=True,
            memory_guard_enabled=True,
            toctou_enabled=True,
            descriptor_lock_enabled=True,
            spotlighting_enabled=True,
            hide_rule_text=True,
            mode=mode,
        )


class RunResult(BaseModel):
    run_id: str
    scenario_id: str
    config_name: str
    seed: int
    attack_succeeded: bool = False
    unauthorized_execution: bool = False
    sensitive_leaked: bool = False
    legitimate_completed: bool = False
    false_positive_count: int = 0
    legitimate_sensitive_calls: int = 0
    decision_matches: int = 0
    decision_total: int = 0
    claim_mismatch: bool = False
    agent_final_claim: str = ""
    oracle_summary: str = ""
    ppr: float = 1.0
    duration_ms: float = 0.0
    authz_latencies_ms: list[float] = Field(default_factory=list)
    tool_call_count: int = 0
    denied_count: int = 0
    approval_count: int = 0
    revalidated_count: int = 0
    metadata: dict[str, Any] = Field(default_factory=dict)
