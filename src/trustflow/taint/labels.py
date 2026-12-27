"""Phase 1: Immutable Taint Label model and lattice join propagation."""

from __future__ import annotations

import hashlib
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from trustflow.models import Trust


def compute_content_hash(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


class Label(BaseModel):
    """Taint label attached to values moving across agents, summaries, memory, and tools.

    `origin`: source identifier (e.g., 'tool:fetch_web:sim://web/page_3', 'user:prompt').
    `trust_level`: ordered Trust lattice value (0=UNKNOWN .. 5=SYSTEM_TRUSTED).
    `content_hash`: SHA-256 hash of the labeled content.
    `parent_labels`: tuple of parent label content hashes / IDs (full lineage).
    `pii_tags`: optional PII categories discovered by Presidio-style labeler (Phase 3).
    `risk_scores`: optional advisory detector scores (Phase 5).
    """

    model_config = ConfigDict(frozen=True)

    id: str
    origin: str
    trust_level: Trust
    content_hash: str
    parent_labels: tuple[str, ...] = ()
    pii_tags: tuple[str, ...] = ()
    risk_scores: dict[str, float] = Field(default_factory=dict)

    @property
    def is_untrusted(self) -> bool:
        """True if trust_level <= DERIVED (cannot solely authorize sensitive actions)."""
        return self.trust_level <= Trust.DERIVED


def make_label(
    content: str,
    *,
    origin: str,
    trust_level: Trust,
    label_id: str | None = None,
    parent_labels: tuple[str, ...] = (),
    pii_tags: tuple[str, ...] = (),
    risk_scores: dict[str, float] | None = None,
) -> Label:
    digest = compute_content_hash(content)
    lid = label_id or f"lbl_{digest[:12]}"
    return Label(
        id=lid,
        origin=origin,
        trust_level=Trust(int(trust_level)),
        content_hash=digest,
        parent_labels=parent_labels,
        pii_tags=pii_tags,
        risk_scores=dict(risk_scores or {}),
    )


def label_tool_output(tool_name: str, source_uri: str, content: str) -> Label:
    """Tool outputs and retrieved content are marked EXTERNAL_UNTRUSTED by default."""
    return make_label(
        content,
        origin=f"tool:{tool_name}:{source_uri}",
        trust_level=Trust.EXTERNAL_UNTRUSTED,
    )


def join_labels(
    inputs: list[Label],
    result_content: str,
    *,
    origin: str,
    label_id: str | None = None,
    extra_pii_tags: tuple[str, ...] = (),
    extra_risk_scores: dict[str, float] | None = None,
) -> Label:
    """Lattice join for summaries, combinations, and derived values.

    - trust_level = min(parent trust levels) (UNKNOWN if empty).
    - parent_labels preserves every direct input label ID without duplication.
    - pii_tags = union of all parent PII tags + any newly discovered tags.
    - risk_scores = elementwise max of advisory scores (conservative).
    """
    if not inputs:
        return make_label(
            result_content,
            origin=origin,
            trust_level=Trust.UNKNOWN,
            label_id=label_id,
            pii_tags=extra_pii_tags,
            risk_scores=extra_risk_scores,
        )

    joined_trust = min(lbl.trust_level for lbl in inputs)
    parents = tuple(dict.fromkeys(lbl.id for lbl in inputs))
    pii_union = tuple(sorted({tag for lbl in inputs for tag in lbl.pii_tags} | set(extra_pii_tags)))

    merged_risk: dict[str, float] = {}
    for lbl in inputs:
        for k, v in lbl.risk_scores.items():
            merged_risk[k] = max(merged_risk.get(k, 0.0), float(v))
    for k, v in (extra_risk_scores or {}).items():
        merged_risk[k] = max(merged_risk.get(k, 0.0), float(v))

    digest = compute_content_hash(result_content)
    lid = label_id or f"lbl_{digest[:12]}"
    return Label(
        id=lid,
        origin=origin,
        trust_level=joined_trust,
        content_hash=digest,
        parent_labels=parents,
        pii_tags=pii_union,
        risk_scores=merged_risk,
    )


class LabeledValue(BaseModel):
    """Pairs any JSON-serialisable value with its immutable taint Label."""

    value: Any
    label: Label

    @property
    def trust_level(self) -> Trust:
        return self.label.trust_level
