"""Persist raw tool output + metadata in a predictable folder layout.

runs/<timestamp>_<profile>/
    run.log
    summary.json
    <test_id>/
        command.txt
        stdout.txt      <- this raw text is what the AI agents will read
        stderr.txt
        meta.json
"""

from __future__ import annotations

import json
import re
import shlex
from datetime import datetime
from pathlib import Path

from .runner import RunResult

COOKIE_RE = re.compile(r"(PHPSESSID=)[^;\s'\"]+")


def redact(text: str) -> str:
    """Hide session IDs so logs can be shared / committed safely."""
    return COOKIE_RE.sub(r"\1<redacted>", text)


def new_run_dir(root: Path, profile_name: str) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    safe = re.sub(r"[^A-Za-z0-9_-]+", "-", profile_name)
    run_dir = root / f"{stamp}_{safe}"
    run_dir.mkdir(parents=True, exist_ok=False)
    return run_dir


def save_result(test_dir: Path, test, result: RunResult) -> dict:
    test_dir.mkdir(parents=True, exist_ok=True)
    cmd = redact(shlex.join(result.argv))
    (test_dir / "command.txt").write_text(cmd + "\n", encoding="utf-8")
    (test_dir / "stdout.txt").write_text(redact(result.stdout), encoding="utf-8")
    (test_dir / "stderr.txt").write_text(redact(result.stderr), encoding="utf-8")
    meta = {
        "test_id": test.id,
        "tool": test.tool,
        "category": test.category,
        "ground_truth": test.ground_truth,
        "status": result.status,
        "returncode": result.returncode,
        "duration_s": result.duration_s,
        "error": result.error,
        "command": cmd,
        "stdout_bytes": len(result.stdout.encode()),
    }
    (test_dir / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def save_summary(run_dir: Path, profile, metas: list[dict]) -> Path:
    summary = {
        "profile": profile.name,
        "target": profile.base_url,
        "finished_at": datetime.now().isoformat(timespec="seconds"),
        "tests": metas,
    }
    path = run_dir / "summary.json"
    path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return path
