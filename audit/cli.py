"""Command-line entry point.

    python -m audit.cli --profile profiles/dvwa-low.yaml
    python -m audit.cli --profile profiles/dvwa-low.yaml --only bf-dvwa-low --dry-run
"""

from __future__ import annotations

import argparse
import logging
import os
import shlex
import sys
from pathlib import Path

from . import __version__
from .dvwa_session import DvwaAuthError, login
from .profile import ProfileError, load_profile
from .runner import run_command
from .storage import new_run_dir, redact, save_result, save_summary
from .tools import build_command

log = logging.getLogger("audit")


def resolve_cookie(profile) -> str:
    auth = profile.auth
    kind = auth.get("type", "none")
    if kind == "none":
        return ""
    if kind == "cookie":
        # Manual fallback: cookie from the profile or from an env var
        return os.environ.get(auth.get("cookie_env", "AUDIT_COOKIE"), auth.get("cookie", ""))
    if kind == "dvwa":
        password = os.environ.get(auth.get("password_env", ""), auth.get("password", "password"))
        return login(profile.base_url, auth.get("username", "admin"), password, auth.get("security", "low"))
    raise ProfileError(f"unknown auth type '{kind}'")


def setup_logging(run_dir: Path | None, verbose: bool) -> None:
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    if run_dir:
        handlers.append(logging.FileHandler(run_dir / "run.log", encoding="utf-8"))
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S",
        handlers=handlers,
        force=True,
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="audit", description="Run scanner test cases from a target profile and store raw output.")
    ap.add_argument("--profile", required=True, help="path to a YAML target profile")
    ap.add_argument("--only", nargs="+", metavar="TEST_ID", help="run only these test ids")
    ap.add_argument("--out", default="runs", help="output root folder (default: runs/)")
    ap.add_argument("--dry-run", action="store_true", help="print commands, execute nothing")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args(argv)

    try:
        profile = load_profile(args.profile)
    except (ProfileError, OSError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2

    tests = profile.tests
    if args.only:
        unknown = set(args.only) - {t.id for t in tests}
        if unknown:
            print(f"[!] unknown test id(s): {', '.join(sorted(unknown))}", file=sys.stderr)
            return 2
        tests = [t for t in tests if t.id in args.only]

    run_dir = None if args.dry_run else new_run_dir(Path(args.out), profile.name)
    setup_logging(run_dir, args.verbose)
    log.info("profile=%s target=%s tests=%d", profile.name, profile.base_url, len(tests))

    try:
        cookie = "PHPSESSID=<dry-run>; security=low" if args.dry_run and profile.auth.get("type") == "dvwa" else resolve_cookie(profile)
    except (DvwaAuthError, ProfileError, OSError) as exc:
        log.error("authentication failed: %s", exc)
        return 3
    if cookie:
        log.info("session ready: %s", redact(cookie))

    metas = []
    for test in tests:
        test_dir = (run_dir / test.id) if run_dir else Path(args.out) / "_dry" / test.id
        argv_ = build_command(profile, test, cookie, test_dir)
        if args.dry_run:
            print(f"\n# {test.id} ({test.tool}, {test.category})\n{redact(shlex.join(argv_))}")
            continue
        test_dir.mkdir(parents=True, exist_ok=True)
        log.info("[%s] running %s ...", test.id, test.tool)
        result = run_command(argv_, test.timeout)
        meta = save_result(test_dir, test, result)
        metas.append(meta)
        log.info("[%s] %s rc=%s in %.1fs (%d bytes stdout)", test.id, result.status,
                 result.returncode, result.duration_s, meta["stdout_bytes"])
        if result.error:
            log.warning("[%s] %s", test.id, result.error)

    if run_dir:
        path = save_summary(run_dir, profile, metas)
        log.info("done -> %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
