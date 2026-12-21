"""Execute a command, capture everything, never crash the whole run."""

from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import dataclass


@dataclass
class RunResult:
    argv: list[str]
    returncode: int | None
    stdout: str
    stderr: str
    duration_s: float
    status: str  # "completed" | "timeout" | "tool_missing" | "error"
    error: str | None = None


def run_command(argv: list[str], timeout: int) -> RunResult:
    if shutil.which(argv[0]) is None:
        return RunResult(argv, None, "", "", 0.0, "tool_missing", f"'{argv[0]}' not found in PATH")

    start = time.monotonic()
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            stdin=subprocess.DEVNULL,  # tools must never block waiting for input
        )
        return RunResult(argv, proc.returncode, proc.stdout, proc.stderr,
                         round(time.monotonic() - start, 2), "completed")
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return RunResult(argv, None, out, err, round(time.monotonic() - start, 2),
                         "timeout", f"killed after {timeout}s")
    except OSError as exc:
        return RunResult(argv, None, "", "", round(time.monotonic() - start, 2), "error", str(exc))
