"""Localhost-only read-only UI server for browsing TrustFlow SQLite runs & evaluations."""

from __future__ import annotations

import functools
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from trustflow.report.html_report import render_html_report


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
    handler = functools.partial(SimpleHTTPRequestHandler, directory=str(out_dir.resolve()))
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    print(f"TrustFlow UI serving strictly on http://127.0.0.1:{port}/index.html (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
