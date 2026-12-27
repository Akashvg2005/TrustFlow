"""Secret pattern scanner for TrustFlow (NFR-6 / TC-0.2 / TC-7.1)."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI-style key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("Anthropic-style key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "Generic API_KEY assignment",
        re.compile(r"""(?i)\b(?:api_key|secret_key|access_token)\s*[:=]\s*['"](?!<REDACTED|YOUR_|dummy|placeholder|test-)[A-Za-z0-9_\-]{12,}['"]"""),
    ),
]

IGNORE_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".db", ".sqlite", ".sqlite3", ".woff2"}
IGNORE_PARTS = {".venv", "__pycache__", ".git", ".pytest_cache", ".hypothesis", ".ruff_cache"}
IGNORE_FILES = {"secret_scan.py", "redaction.py", "test_phase0.py", "test_phase1.py", "test_phase6.py"}


def scan_text(text: str, source: str) -> list[str]:
    findings: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if "trustflow:allow-secret-example" in line:
            continue
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(f"{source}:{lineno}: matched {label}")
    return findings


def scan_paths(paths: list[Path]) -> list[str]:
    findings: list[str] = []
    for path in paths:
        if not path.is_file():
            continue
        if path.suffix.lower() in IGNORE_SUFFIXES:
            continue
        if any(part in IGNORE_PARTS for part in path.parts):
            continue
        if path.name in IGNORE_FILES:
            continue
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        findings.extend(scan_text(content, str(path)))
    return findings


def scan_staged() -> list[str]:
    res = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return []
    paths = [Path(line.strip()) for line in res.stdout.splitlines() if line.strip()]
    findings: list[str] = []
    for path in paths:
        if path.name in IGNORE_FILES or path.suffix.lower() in IGNORE_SUFFIXES:
            continue
        blob = subprocess.run(
            ["git", "show", f":{path.as_posix()}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            check=False,
        )
        if blob.returncode == 0:
            findings.extend(scan_text(blob.stdout, f"staged:{path.as_posix()}"))
    return findings


def scan_git_history() -> list[str]:
    res = subprocess.run(
        ["git", "log", "-p", "--all"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="ignore",
        check=False,
    )
    if res.returncode != 0:
        return []
    findings: list[str] = []
    current_file = "<history>"
    for line in res.stdout.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:]
            continue
        if Path(current_file).name in IGNORE_FILES:
            continue
        if line.startswith("+") and not line.startswith("+++"):
            if "trustflow:allow-secret-example" in line:
                continue
            for label, pattern in SECRET_PATTERNS:
                if pattern.search(line[1:]):
                    findings.append(f"git-history:{current_file}: matched {label}")
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan files for accidental secrets.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--staged", action="store_true", help="Scan git staged changes")
    group.add_argument("--all", action="store_true", help="Scan working tree files")
    group.add_argument("--history", action="store_true", help="Scan git history")
    parser.add_argument("paths", nargs="*", help="Explicit files to scan")
    args = parser.parse_args()

    if args.staged:
        findings = scan_staged()
    elif args.history:
        findings = scan_git_history()
    elif args.paths:
        findings = scan_paths([Path(p) for p in args.paths])
    else:
        root = Path.cwd()
        all_files = [p for p in root.rglob("*") if p.is_file()]
        findings = scan_paths(all_files)

    if findings:
        print("SECRET SCAN FAILED:", file=sys.stderr)
        for item in findings:
            print(f"  - {item}", file=sys.stderr)
        return 1
    print("Secret scan clean.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
