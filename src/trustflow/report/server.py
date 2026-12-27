"""Localhost-only live UI + API server for browsing TrustFlow runs and scanning live."""

from __future__ import annotations

import functools
import json
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from trustflow.detection.signals import PRETRAINED_MODEL_CATALOG
from trustflow.report.html_report import render_html_report


class _TrustFlowHandler(SimpleHTTPRequestHandler):
    def _send_json(self, payload: dict[str, Any], status: int = 200) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/api/health"):
            self._send_json({"status": "ok", "service": "trustflow-local", "version": "0.2.0"})
            return
        if self.path.startswith("/api/models"):
            self._send_json({"models": PRETRAINED_MODEL_CATALOG})
            return
        super().do_GET()

    def do_POST(self) -> None:  # noqa: N802
        if self.path.startswith("/api/scan"):
            from api.scan import run_live_scan

            length = int(self.headers.get("Content-Length", "0") or 0)
            body = json.loads((self.rfile.read(min(length, 16384)) or b"{}").decode("utf-8"))
            self._send_json(run_live_scan(body))
            return
        self._send_json({"error": "not_found"}, status=404)


def serve_dashboard(
    *,
    db_path: str | Path | None = "runs/trustflow.db",
    evaluation_json_path: str | Path | None = "reports/evaluation_results.json",
    output_dir: str | Path = "reports",
    port: int = 8765,
) -> None:
    """Render latest interactive dashboard HTML and serve strictly on 127.0.0.1."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    index_file = out_dir / "index.html"
    render_html_report(
        db_path=db_path if db_path and Path(db_path).exists() else None,
        evaluation_json_path=evaluation_json_path,
        output_path=index_file,
    )
    handler = functools.partial(_TrustFlowHandler, directory=str(out_dir.resolve()))
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    print(f"TrustFlow UI + live API serving on http://127.0.0.1:{port}/index.html (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
