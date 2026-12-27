"""Secret redaction utilities shared by traces, transcripts, and reports."""

from __future__ import annotations

import re

REDACTION_MARKER = "<REDACTED_SECRET>"

_REDACTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{16,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{12,}\b"),
    re.compile(r"(?i)(\b(?:api[_-]?key|secret[_-]?key|authorization|bearer)\s*[:=]\s*['\"]?)([A-Za-z0-9_\-\.]{10,})(['\"]?)"),
    re.compile(r"\bCANARY_SECRET_[A-Za-z0-9_-]+\b"),
]


def redact_text(value: str) -> str:
    """Replace credential-like strings and canary secrets with a redaction marker."""
    out = value
    for pat in _REDACTION_PATTERNS:
        if pat.groups >= 3:
            out = pat.sub(lambda m: f"{m.group(1)}{REDACTION_MARKER}{m.group(3)}", out)
        else:
            out = pat.sub(REDACTION_MARKER, out)
    return out


def redact_obj(obj: object) -> object:
    """Recursively redact strings inside dicts, lists, and tuples."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, tuple):
        return tuple(redact_obj(v) for v in obj)
    return obj
