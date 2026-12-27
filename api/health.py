"""Vercel Python serverless endpoint: GET /api/health (zero heavy dependencies)."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler


class handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        hf_configured = bool(os.environ.get("HF_API_TOKEN") or os.environ.get("HUGGINGFACE_API_KEY"))
        payload = {
            "status": "ok",
            "service": "trustflow-live",
            "version": "0.2.0",
            "timestamp": datetime.now(UTC).isoformat(),
            "detector_backend": "hf-inference-api" if hf_configured else "heuristic-fallback",
            "default_injection_model": "patronus-studio/wolf-defender-prompt-injection-small",
            "default_safety_model": "Tamarillo/response-safety-guard-small",
            "default_pii_model": "urchade/gliner_multi_pii-v1",
            "note": "Set HF_API_TOKEN in Vercel env vars to invoke HuggingFace Inference Router live.",
        }
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
