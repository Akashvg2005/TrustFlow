"""Vercel Python serverless endpoint: GET /api/models (curated 2026 pretrained model catalog)."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler

MODELS = [
    {
        "id": "patronus-studio/wolf-defender-prompt-injection-small",
        "role": "prompt_injection",
        "params": "141M (mmBERT)",
        "format": "PyTorch / FP16 ONNX (<300MB)",
        "license": "Open (non-gated)",
        "recommended": True,
    },
    {
        "id": "protectai/deberta-v3-base-injection-onnx",
        "role": "prompt_injection",
        "params": "86M-184M",
        "format": "Quantized ONNX",
        "license": "Open (non-gated)",
        "recommended": False,
    },
    {
        "id": "neuralchemy/prompt-injection-detector",
        "role": "prompt_injection",
        "params": "TF-IDF + classical ML",
        "format": "joblib",
        "license": "Open (non-gated)",
        "recommended": False,
    },
    {
        "id": "meta-llama/Llama-Prompt-Guard-2-86M",
        "role": "prompt_injection",
        "params": "86M",
        "format": "PyTorch",
        "license": "Gated (Llama license)",
        "recommended": False,
    },
    {
        "id": "Tamarillo/response-safety-guard-small",
        "role": "output_safety",
        "params": "140.6M (mmBERT-small)",
        "format": "PyTorch",
        "license": "Apache-2.0 (non-gated)",
        "recommended": True,
    },
    {
        "id": "Tamarillo/response-safety-guard-tiny-en",
        "role": "output_safety",
        "params": "32M",
        "format": "PyTorch",
        "license": "Apache-2.0 (non-gated)",
        "recommended": False,
    },
    {
        "id": "prem-research/MiniGuard-v0.1",
        "role": "output_safety",
        "params": "0.6B",
        "format": "PyTorch",
        "license": "Open (non-gated)",
        "recommended": False,
    },
    {
        "id": "urchade/gliner_multi_pii-v1",
        "role": "pii_ner",
        "params": "160M-300M",
        "format": "PyTorch / GLiNER",
        "license": "Open (non-gated)",
        "recommended": True,
    },
    {
        "id": "fastino/gliner2-privacy-filter-PII-multi",
        "role": "pii_ner",
        "params": "0.3B",
        "format": "PyTorch / GLiNER2",
        "license": "Open (non-gated)",
        "recommended": False,
    },
]


class handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        raw = json.dumps({"models": MODELS}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "public, max-age=300")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
