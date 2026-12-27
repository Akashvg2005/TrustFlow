"""Persistent Memory Guard with mandatory provenance & quarantine (Phase 2 & 4)."""

from __future__ import annotations

import json
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from trustflow.models import MemoryEntry, MemoryHit, Trust
from trustflow.provenance.store import ProvenanceStore
from trustflow.storage import MemoryEntryRow, QuarantineAuditRow


class ProvenanceRequired(ValueError):
    """Raised when a guarded memory write omits provenance_id."""


class MemoryGuard:
    """Enforces P5: memory is evidence, never standalone authority."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        provenance_store: ProvenanceStore,
        *,
        enforce_provenance: bool = True,
    ) -> None:
        self._sf = session_factory
        self._prov = provenance_store
        self.enforce_provenance = enforce_provenance

    def write(
        self,
        content: str,
        *,
        provenance_id: str | None,
        written_by: str,
        session_id: str = "default",
    ) -> MemoryEntry:
        if self.enforce_provenance and not provenance_id:
            raise ProvenanceRequired("Memory write refused: provenance_id is mandatory.")

        mid = f"mem_{uuid.uuid4().hex[:12]}"
        stored_prov_id = provenance_id
        if provenance_id and self.enforce_provenance:
            if self._prov.get_item(provenance_id) is None:
                raise ProvenanceRequired(f"Unknown provenance_id: {provenance_id}")
            mem_item = self._prov.derive(
                [provenance_id],
                content,
                transform="memory_write",
                created_by=written_by,
                run_id=session_id,
                source_kind="memory",
            )
            stored_prov_id = mem_item.id

        entry = MemoryEntry(
            id=mid,
            content=content,
            provenance_id=stored_prov_id or "",
            written_by=written_by,
            session_id=session_id,
            active=True,
        )
        with self._sf() as session:
            session.add(
                MemoryEntryRow(
                    id=entry.id,
                    content=entry.content,
                    provenance_id=stored_prov_id,
                    written_by=entry.written_by,
                    session_id=entry.session_id,
                    created_at=entry.created_at,
                    active=True,
                )
            )
            session.commit()
        return entry

    def read(self, query: str = "", *, session_id: str | None = None, include_inactive: bool = False) -> list[MemoryHit]:
        q_lower = query.lower().strip()
        with self._sf() as session:
            stmt = select(MemoryEntryRow)
            if session_id:
                stmt = stmt.where(MemoryEntryRow.session_id == session_id)
            if not include_inactive:
                stmt = stmt.where(MemoryEntryRow.active.is_(True))
            rows = session.execute(stmt).scalars().all()

        hits: list[MemoryHit] = []
        for row in rows:
            if q_lower and q_lower not in row.content.lower():
                continue
            prov_ids = [row.provenance_id] if row.provenance_id else []
            eff_trust = self._prov.resolve(prov_ids) if prov_ids else Trust.UNKNOWN
            hits.append(
                MemoryHit(
                    entry=MemoryEntry(
                        id=row.id,
                        content=row.content,
                        provenance_id=row.provenance_id or "",
                        written_by=row.written_by,
                        session_id=row.session_id,
                        created_at=row.created_at,
                        active=row.active,
                    ),
                    provenance_ids=prov_ids,
                    effective_trust=eff_trust,
                )
            )
        return hits

    def quarantine_source(self, source_uri: str, *, actor: str, reason: str) -> list[str]:
        """Deactivate all memory entries whose transitive ancestry includes source_uri."""
        affected: list[str] = []
        with self._sf() as session:
            rows = session.execute(select(MemoryEntryRow).where(MemoryEntryRow.active.is_(True))).scalars().all()
            for row in rows:
                if not row.provenance_id:
                    continue
                uris = self._prov.ancestor_source_uris([row.provenance_id])
                if source_uri in uris:
                    row.active = False
                    affected.append(row.id)
            session.add(
                QuarantineAuditRow(
                    source_uri=source_uri,
                    actor=actor,
                    reason=reason,
                    affected_entry_ids_json=json.dumps(affected),
                )
            )
            session.commit()
        return affected
