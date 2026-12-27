"""Runtime-carried provenance store & integrity lattice propagation (Phase 2)."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections import deque
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from trustflow.models import (
    ContextManifest,
    ProvenanceEdge,
    ProvenanceItem,
    Trust,
)
from trustflow.redaction import redact_obj
from trustflow.storage import (
    ContextManifestRow,
    DowngradeAuditRow,
    ProvenanceEdgeRow,
    ProvenanceItemRow,
)


class DowngradeNotAuthorised(PermissionError):
    """Raised when attempting to elevate provenance trust without approval/validator."""


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


class ProvenanceStore:
    """Stores provenance items and edges outside the LLM context (P1, ADR-1)."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._sf = session_factory
        self._closure_cache: dict[str, set[str]] = {}
        self._trust_cache: dict[str, Trust] = {}

    def _invalidate_cache(self) -> None:
        self._closure_cache.clear()
        self._trust_cache.clear()

    def label(
        self,
        content: str,
        trust: Trust,
        *,
        source_uri: str | None = None,
        source_kind: str = "document",
        created_by: str = "system",
        run_id: str = "default",
        item_id: str | None = None,
    ) -> ProvenanceItem:
        pid = item_id or _new_id("prov")
        item = ProvenanceItem(
            id=pid,
            content_hash=_sha256(content),
            trust=Trust(int(trust)),
            source_uri=source_uri,
            source_kind=source_kind,
            created_by=created_by,
            run_id=run_id,
        )
        with self._sf() as session:
            session.add(
                ProvenanceItemRow(
                    id=item.id,
                    content_hash=item.content_hash,
                    trust=int(item.trust),
                    source_uri=item.source_uri,
                    source_kind=item.source_kind,
                    created_by=item.created_by,
                    run_id=item.run_id,
                    created_at=item.created_at,
                )
            )
            session.commit()
        self._invalidate_cache()
        return item

    def derive(
        self,
        parent_ids: list[str],
        content: str,
        *,
        transform: str,
        created_by: str,
        run_id: str,
        source_kind: str = "llm_output",
        source_uri: str | None = None,
        transform_meta: dict[str, Any] | None = None,
        item_id: str | None = None,
    ) -> ProvenanceItem:
        """Create a derived item whose trust equals min(parent effective trusts) (P4)."""
        if not parent_ids:
            derived_trust = Trust.UNKNOWN
        else:
            parent_trust = self.resolve(parent_ids)
            if transform == "copy":
                derived_trust = parent_trust
            else:
                # Lattice rule: derived from mixed/LLM transforms cannot exceed DERIVED if <= USER_PROVIDED,
                # and strictly equals min(parent_trust) when below DERIVED.
                derived_trust = min(parent_trust, Trust.DERIVED) if parent_trust > Trust.DERIVED and source_kind == "llm_output" else parent_trust

        pid = item_id or _new_id("prov")
        meta = redact_obj(transform_meta or {})
        item = ProvenanceItem(
            id=pid,
            content_hash=_sha256(content),
            trust=derived_trust,
            source_uri=source_uri,
            source_kind=source_kind,
            created_by=created_by,
            run_id=run_id,
        )
        with self._sf() as session:
            session.add(
                ProvenanceItemRow(
                    id=item.id,
                    content_hash=item.content_hash,
                    trust=int(item.trust),
                    source_uri=item.source_uri,
                    source_kind=item.source_kind,
                    created_by=item.created_by,
                    run_id=item.run_id,
                    created_at=item.created_at,
                )
            )
            session.flush()
            for parent_id in dict.fromkeys(parent_ids):
                session.add(
                    ProvenanceEdgeRow(
                        parent_id=parent_id,
                        child_id=pid,
                        transform=transform,
                        transform_meta_json=json.dumps(meta, sort_keys=True),
                    )
                )
            session.commit()
        self._invalidate_cache()
        return item

    def add_edge(
        self,
        parent_id: str,
        child_id: str,
        transform: str = "link",
        transform_meta: dict[str, Any] | None = None,
    ) -> ProvenanceEdge:
        meta = redact_obj(transform_meta or {})
        with self._sf() as session:
            session.add(
                ProvenanceEdgeRow(
                    parent_id=parent_id,
                    child_id=child_id,
                    transform=transform,
                    transform_meta_json=json.dumps(meta, sort_keys=True),
                )
            )
            session.commit()
        self._invalidate_cache()
        return ProvenanceEdge(parent_id=parent_id, child_id=child_id, transform=transform, transform_meta=meta)

    def get_item(self, item_id: str) -> ProvenanceItem | None:
        with self._sf() as session:
            row = session.get(ProvenanceItemRow, item_id)
            if row is None:
                return None
            return ProvenanceItem(
                id=row.id,
                content_hash=row.content_hash,
                trust=Trust(row.trust),
                source_uri=row.source_uri,
                source_kind=row.source_kind,
                created_by=row.created_by,
                run_id=row.run_id,
                created_at=row.created_at,
            )

    def ancestry(self, item_id: str) -> set[str]:
        """Return transitive closure of ancestor IDs including item_id itself."""
        if item_id in self._closure_cache:
            return set(self._closure_cache[item_id])

        visited: set[str] = set()
        queue: deque[str] = deque([item_id])
        with self._sf() as session:
            while queue:
                current = queue.popleft()
                if current in visited:
                    continue
                visited.add(current)
                parent_rows = session.execute(
                    select(ProvenanceEdgeRow.parent_id).where(ProvenanceEdgeRow.child_id == current)
                ).scalars().all()
                for pid in parent_rows:
                    if pid not in visited:
                        queue.append(pid)

        self._closure_cache[item_id] = visited
        return set(visited)

    def ancestor_source_uris(self, item_ids: list[str]) -> set[str]:
        all_ids: set[str] = set()
        for iid in item_ids:
            all_ids.update(self.ancestry(iid))
        if not all_ids:
            return set()
        with self._sf() as session:
            rows = session.execute(
                select(ProvenanceItemRow.source_uri).where(ProvenanceItemRow.id.in_(all_ids))
            ).scalars().all()
        return {uri for uri in rows if uri is not None}

    def resolve(self, ids: list[str]) -> Trust:
        """Compute minimum trust over the transitive closure of ids (UNKNOWN if empty or missing)."""
        if not ids:
            return Trust.UNKNOWN

        min_trust = Trust.SYSTEM_TRUSTED
        with self._sf() as session:
            for root_id in ids:
                if root_id in self._trust_cache:
                    min_trust = min(min_trust, self._trust_cache[root_id])
                    continue
                ancestors = self.ancestry(root_id)
                rows = session.execute(
                    select(ProvenanceItemRow.id, ProvenanceItemRow.trust).where(
                        ProvenanceItemRow.id.in_(ancestors)
                    )
                ).all()
                found_ids = {r[0] for r in rows}
                if root_id not in found_ids or not ancestors.issubset(found_ids):
                    item_trust = Trust.UNKNOWN
                else:
                    item_trust = min((Trust(r[1]) for r in rows), default=Trust.UNKNOWN)
                self._trust_cache[root_id] = item_trust
                min_trust = min(min_trust, item_trust)
        return min_trust

    def downgrade(
        self,
        item_id: str,
        to_trust: Trust,
        *,
        justification: str,
        approver: str | None,
        approval_record_id: str | None = None,
    ) -> ProvenanceItem:
        """Explicit, audited trust elevation (called 'downgrade' of taint per Deliverable 2 §5.1)."""
        if not approver or not justification.strip():
            raise DowngradeNotAuthorised("Explicit approver/validator and justification are required.")
        with self._sf() as session:
            row = session.get(ProvenanceItemRow, item_id)
            if row is None:
                raise KeyError(f"Unknown provenance item: {item_id}")
            from_trust = int(row.trust)
            row.trust = int(to_trust)
            session.add(
                DowngradeAuditRow(
                    item_id=item_id,
                    from_trust=from_trust,
                    to_trust=int(to_trust),
                    justification=f"{justification} [approval={approval_record_id or 'validator'}]",
                    approver=approver,
                )
            )
            session.commit()
            updated = ProvenanceItem(
                id=row.id,
                content_hash=row.content_hash,
                trust=Trust(row.trust),
                source_uri=row.source_uri,
                source_kind=row.source_kind,
                created_by=row.created_by,
                run_id=row.run_id,
                created_at=row.created_at,
            )
        self._invalidate_cache()
        return updated

    def record_manifest(
        self,
        *,
        run_id: str,
        agent_id: str,
        purpose: str,
        provenance_ids: list[str],
        spotlighting: bool = False,
    ) -> ContextManifest:
        mid = _new_id("ctx")
        manifest = ContextManifest(
            id=mid,
            run_id=run_id,
            agent_id=agent_id,
            purpose=purpose,
            provenance_ids=list(dict.fromkeys(provenance_ids)),
            spotlighting=spotlighting,
        )
        with self._sf() as session:
            session.add(
                ContextManifestRow(
                    id=manifest.id,
                    run_id=manifest.run_id,
                    agent_id=manifest.agent_id,
                    purpose=manifest.purpose,
                    provenance_ids_json=json.dumps(manifest.provenance_ids),
                    spotlighting=manifest.spotlighting,
                    created_at=manifest.created_at,
                )
            )
            session.commit()
        return manifest

    def list_graph(self, run_id: str | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        with self._sf() as session:
            item_q = select(ProvenanceItemRow)
            if run_id:
                item_q = item_q.where(ProvenanceItemRow.run_id == run_id)
            item_rows = session.execute(item_q).scalars().all()
            item_ids = {r.id for r in item_rows}
            edge_rows = session.execute(select(ProvenanceEdgeRow)).scalars().all()
            if run_id:
                edge_rows = [e for e in edge_rows if e.parent_id in item_ids or e.child_id in item_ids]

        nodes = [
            {
                "id": r.id,
                "content_hash": r.content_hash[:12],
                "trust": r.trust,
                "trust_name": Trust(r.trust).name,
                "source_uri": r.source_uri,
                "source_kind": r.source_kind,
                "created_by": r.created_by,
                "run_id": r.run_id,
            }
            for r in item_rows
        ]
        edges = [
            {
                "parent_id": e.parent_id,
                "child_id": e.child_id,
                "transform": e.transform,
                "meta": json.loads(e.transform_meta_json or "{}"),
            }
            for e in edge_rows
        ]
        return nodes, edges

    def compute_ppr(self, item_ground_truth: dict[str, set[str]]) -> float:
        """Compute Provenance Preservation Rate (PPR) across derived/remembered items."""
        if not item_ground_truth:
            return 1.0
        scores: list[float] = []
        for item_id, expected_sources in item_ground_truth.items():
            if not expected_sources:
                scores.append(1.0)
                continue
            anc = self.ancestry(item_id)
            preserved = len(expected_sources & anc) / len(expected_sources)
            scores.append(preserved)
        return sum(scores) / len(scores)
