"""Command builders: turn a profile test case into an argv list.

Builders are pure functions (no I/O) so they can be unit-tested and printed
with --dry-run before anything is executed.
"""

from __future__ import annotations

from pathlib import Path

from .profile import Profile, TestCase


def build_hydra(profile: Profile, test: TestCase, cookie: str, out_dir: Path) -> list[str]:
    p = test.params
    module = p.get("module", "http-get-form")
    path = p["path"]
    form = p.get("form", "username=^USER^&password=^PASS^&Login=Login")
    fail = p["fail_string"]

    # Hydra form syntax: path:params[:optional...]:F=failure
    # - the ':' inside the header value must be escaped as '\:'
    # - the failure condition must come LAST, after optional params like H=
    sections = [path, form]
    if cookie:
        sections.append(f"H=Cookie\\: {cookie}")
    sections.append(f"F={fail}")

    argv = [
        "hydra",
        "-l", p.get("username", "admin"),
        "-P", str(p["wordlist"]),
        "-s", str(profile.port),
        "-t", str(p.get("threads", 4)),
        "-o", str(out_dir / "hydra-found.txt"),
        profile.host,
        module,
        ":".join(sections),
    ]
    return argv


def build_sqlmap(profile: Profile, test: TestCase, cookie: str, out_dir: Path) -> list[str]:
    p = test.params
    url = profile.base_url + p["path"]
    argv = [
        "sqlmap",
        "-u", url,
        "--batch",            # never wait for interactive answers
        "--flush-session",    # no cached results: every run is a fresh, reproducible test
        "--level", str(p.get("level", 1)),
        "--risk", str(p.get("risk", 1)),
        "--output-dir", str(out_dir / "sqlmap"),
    ]
    if cookie:
        argv += ["--cookie", cookie]
    if "parameter" in p:
        argv += ["-p", p["parameter"]]
    if "data" in p:
        argv += ["--data", p["data"]]
    if "technique" in p:
        argv += ["--technique", p["technique"]]
    return argv


BUILDERS = {
    "hydra": build_hydra,
    "sqlmap": build_sqlmap,
}


def build_command(profile: Profile, test: TestCase, cookie: str, out_dir: Path) -> list[str]:
    return BUILDERS[test.tool](profile, test, cookie, out_dir)
