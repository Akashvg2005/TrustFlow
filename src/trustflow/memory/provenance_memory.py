"""Phase 4: Memory provenance with trust score, timestamp decay, and re-verification."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta

from pydantic import BaseModel, Field

from trustflow.models import Trust
from trustflow.taint.labels import Label, make_label


def _utcnow() -> datetime:
    return datetime.now(UTC)


class MemoryRecord(BaseModel):
    """Stores a memory entry with source, content hash, trust score, timestamp, and verification state."""

    id: str
    content: str
    source: str
    content_hash: str
    trust_score: float = Field(ge=0.0, le=1.0)
    timestamp: datetime = Field(default_factory=_utcnow)
    verified: bool = False
    verified_by: str | None = None
    verified_at: datetime | None = None
    label: Label

    def decayed_trust_score(self, *, now: datetime | None = None, half_life_days: float = 30.0) -> float:
        """Old, unverified entries exponentially decay toward 0 over time."""
        if self.verified:
            return self.trust_score
        ref = now or _utcnow()
        age_seconds = max(0.0, (ref - self.timestamp).total_seconds())
        age_days = age_seconds / 86400.0
        if half_life_days <= 0:
            return 0.0
        return self.trust_score * (0.5 ** (age_days / half_life_days))

    def can_drive_sensitive_action(
        self,
        *,
        now: datetime | None = None,
        min_trust_score: float = 0.70,
        half_life_days: float = 30.0,
    ) -> bool:
        """Low-trust or decayed unverified memories cannot drive sensitive actions."""
        if self.verified:
            return self.trust_score >= min_trust_score
        if self.label.is_untrusted:
            return False
        return self.decayed_trust_score(now=now, half_life_days=half_life_days) >= min_trust_score


class MemoryProvenanceStore:
    """In-memory versioned memory store supporting Phase 4 decay and trusted re-verification."""

    def __init__(self, *, half_life_days: float = 30.0, min_sensitive_trust: float = 0.70) -> None:
        self.half_life_days = half_life_days
        self.min_sensitive_trust = min_sensitive_trust
        self._records: dict[str, MemoryRecord] = {}

    def write(
        self,
        content: str,
        *,
        label: Label,
        trust_score: float | None = None,
        timestamp: datetime | None = None,
    ) -> MemoryRecord:
        if trust_score is None:
            # Map lattice level (0..5) to normalized baseline trust score.
            trust_score = {
                Trust.UNKNOWN: 0.0,
                Trust.EXTERNAL_UNTRUSTED: 0.2,
                Trust.DERIVED: 0.4,
                Trust.VERIFIED_INTERNAL: 0.75,
                Trust.USER_PROVIDED: 0.90,
                Trust.SYSTEM_TRUSTED: 1.0,
            }[label.trust_level]

        rid = f"memv_{uuid.uuid4().hex[:10]}"
        chash = hashlib.sha256(content.encode("utf-8")).hexdigest()
        rec = MemoryRecord(
            id=rid,
            content=content,
            source=label.origin,
            content_hash=chash,
            trust_score=max(0.0, min(1.0, trust_score)),
            timestamp=timestamp or _utcnow(),
            verified=label.trust_level >= Trust.VERIFIED_INTERNAL,
            label=label,
        )
        self._records[rid] = rec
        return rec

    def get(self, record_id: str) -> MemoryRecord | None:
        return self._records.get(record_id)

    def can_use_for_sensitive_action(self, record_id: str, *, now: datetime | None = None) -> bool:
        rec = self._records.get(record_id)
        if rec is None:
            return False
        return rec.can_drive_sensitive_action(
            now=now,
            min_trust_score=self.min_sensitive_trust,
            half_life_days=self.half_life_days,
        )

    def age_entry(self, record_id: str, days: float) -> MemoryRecord:
        """Helper for tests/simulations to fast-forward entry timestamp."""
        rec = self._records[record_id]
        updated = rec.model_copy(update={"timestamp": rec.timestamp - timedelta(days=days)})
        self._records[record_id] = updated
        return updated

    def verify_against_trusted_source(
        self,
        record_id: str,
        *,
        trusted_source_uri: str,
        verifier: str,
        now: datetime | None = None,
    ) -> MemoryRecord:
        """Re-verify an untrusted or decayed memory entry against a trusted source."""
        rec = self._records[record_id]
        ts = now or _utcnow()
        new_label = make_label(
            rec.content,
            origin=f"verified:{trusted_source_uri}",
            trust_level=Trust.VERIFIED_INTERNAL,
            parent_labels=(rec.label.id,),
            pii_tags=rec.label.pii_tags,
            risk_scores=rec.label.risk_scores,
        )
        updated = rec.model_copy(
            update={
                "verified": True,
                "verified_by": verifier,
                "verified_at": ts,
                "trust_score": max(rec.trust_score, 0.85),
                "label": new_label,
            }
        )
        self._records[record_id] = updated
        return updated
