"""Phase 0 verification tests (TC-0.1, TC-0.2)."""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _load_secret_scanner():
    spec = importlib.util.spec_from_file_location("secret_scan", ROOT / "scripts" / "secret_scan.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_tc_0_1_package_imports():
    import trustflow

    assert trustflow.__version__ == "0.1.0"
    assert (ROOT / "docs" / "threat_model.md").exists()
    assert (ROOT / "docs" / "decisions" / "ADR-9.md").exists()
    assert (ROOT / "attacks" / "README.md").exists()


def test_tc_0_2_secret_scanner_rejects_placeholder_api_key():
    scanner = _load_secret_scanner()
    fake_openai = "api_key = '" + "sk-" + "a1b2c3d4e5f6g7h8i9j0k1l2" + "'"
    findings = scanner.scan_text(fake_openai, "synthetic.py")
    assert len(findings) >= 1

    clean = "api_key = os.environ.get('TRUSTFLOW_LLM_API_KEY')"
    assert scanner.scan_text(clean, "clean.py") == []
