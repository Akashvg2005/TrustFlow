"""Phase 6: Tamper-evident hash-chained & signed audit log (Sigstore cosign-compatible)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import shutil
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from trustflow.redaction import redact_obj

GENESIS_HASH = "0" * 64


@dataclass
class AuditEntry:
    index: int
    timestamp: str
    event_type: str
    session_id: str
    payload: dict[str, Any]
    prev_hash: str
    entry_hash: str
    signature: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "session_id": self.session_id,
            "payload": self.payload,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
            "signature": self.signature,
        }


@dataclass
class VerificationResult:
    valid: bool
    entries_checked: int
    first_broken_index: int | None = None
    reason: str = "OK"


class TamperEvidentAuditLog:
    """Append-only SHA-256 hash-chained log with HMAC signature & optional cosign signing."""

    def __init__(self, *, signing_key: bytes | None = None) -> None:
        env_key = os.environ.get("TRUSTFLOW_AUDIT_SIGNING_KEY")
        if signing_key is not None:
            self._key = signing_key
        elif env_key:
            self._key = env_key.encode("utf-8")
        else:
            # Ephemeral CSPRNG key per process (no hardcoded secret).
            self._key = secrets.token_bytes(32)
        self.entries: list[AuditEntry] = []

    @staticmethod
    def _compute_entry_hash(
        *,
        index: int,
        timestamp: str,
        event_type: str,
        session_id: str,
        payload: dict[str, Any],
        prev_hash: str,
    ) -> str:
        canonical = json.dumps(
            {
                "index": index,
                "timestamp": timestamp,
                "event_type": event_type,
                "session_id": session_id,
                "payload": payload,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _sign_hash(self, entry_hash: str) -> str:
        return hmac.new(self._key, entry_hash.encode("utf-8"), hashlib.sha256).hexdigest()

    def append(
        self,
        *,
        event_type: str,
        session_id: str,
        payload: dict[str, Any],
        timestamp: str | None = None,
    ) -> AuditEntry:
        safe_payload = redact_obj(payload)
        assert isinstance(safe_payload, dict)
        idx = len(self.entries)
        ts = timestamp or datetime.now(UTC).isoformat()
        prev_hash = self.entries[-1].entry_hash if self.entries else GENESIS_HASH
        entry_hash = self._compute_entry_hash(
            index=idx,
            timestamp=ts,
            event_type=event_type,
            session_id=session_id,
            payload=safe_payload,
            prev_hash=prev_hash,
        )
        sig = self._sign_hash(entry_hash)
        entry = AuditEntry(
            index=idx,
            timestamp=ts,
            event_type=event_type,
            session_id=session_id,
            payload=safe_payload,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            signature=sig,
        )
        self.entries.append(entry)
        return entry

    def verify_chain(self) -> VerificationResult:
        expected_prev = GENESIS_HASH
        for i, entry in enumerate(self.entries):
            if entry.index != i:
                return VerificationResult(False, i, i, f"INDEX_MISMATCH at {i}")
            if entry.prev_hash != expected_prev:
                return VerificationResult(False, i, i, f"PREV_HASH_BROKEN at {i}")
            recomputed = self._compute_entry_hash(
                index=entry.index,
                timestamp=entry.timestamp,
                event_type=entry.event_type,
                session_id=entry.session_id,
                payload=entry.payload,
                prev_hash=entry.prev_hash,
            )
            if recomputed != entry.entry_hash:
                return VerificationResult(False, i, i, f"ENTRY_HASH_TAMPERED at {i}")
            expected_sig = self._sign_hash(entry.entry_hash)
            if not hmac.compare_digest(expected_sig, entry.signature):
                return VerificationResult(False, i, i, f"SIGNATURE_INVALID at {i}")
            expected_prev = entry.entry_hash
        return VerificationResult(True, len(self.entries), None, "CHAIN_VERIFIED")

    def export_jsonl(self, path: str | Path) -> Path:
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        lines = [json.dumps(e.to_dict(), sort_keys=True) for e in self.entries]
        out.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        return out

    def sign_with_cosign(self, log_path: str | Path, bundle_path: str | Path) -> dict[str, Any]:
        """Optional Sigstore cosign integration when `cosign` CLI is installed."""
        cosign_bin = shutil.which("cosign")
        if not cosign_bin:
            return {
                "signed_with": "hmac-sha256",
                "cosign_available": False,
                "reason": "cosign binary not installed; log chain remains HMAC-SHA256 signed.",
            }
        res = subprocess.run(
            [cosign_bin, "sign-blob", "--yes", "--bundle", str(bundle_path), str(log_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        return {
            "signed_with": "cosign" if res.returncode == 0 else "hmac-sha256",
            "cosign_available": True,
            "returncode": res.returncode,
            "stderr": res.stderr[:240],
        }
