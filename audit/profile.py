"""Load and validate a target profile (YAML).

A profile describes ONE characterised lab target: where it is, how to get an
authenticated session, and which test cases to run against it. Recon is done
once by hand and frozen into the profile; the orchestrator only automates
execution and output collection.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

SUPPORTED_TOOLS = {"hydra", "sqlmap"}


class ProfileError(ValueError):
    pass


@dataclass
class TestCase:
    id: str
    tool: str
    category: str
    params: dict[str, Any]
    ground_truth: str | None = None  # "vulnerable" / "not_vulnerable" - used later for per-agent scoring
    timeout: int = 300


@dataclass
class Profile:
    name: str
    base_url: str
    auth: dict[str, Any]
    tests: list[TestCase] = field(default_factory=list)
    source: Path | None = None

    @property
    def host(self) -> str:
        return self.base_url.split("://", 1)[-1].split("/", 1)[0].split(":")[0]

    @property
    def port(self) -> int:
        hostport = self.base_url.split("://", 1)[-1].split("/", 1)[0]
        if ":" in hostport:
            return int(hostport.rsplit(":", 1)[1])
        return 443 if self.base_url.startswith("https") else 80


def _require(d: dict, key: str, where: str) -> Any:
    if key not in d or d[key] in (None, ""):
        raise ProfileError(f"missing '{key}' in {where}")
    return d[key]


def load_profile(path: str | Path) -> Profile:
    path = Path(path)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ProfileError(f"invalid YAML in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ProfileError(f"{path} must contain a mapping at the top level")

    target = _require(data, "target", "profile")
    name = _require(data, "name", "profile")
    base_url = _require(target, "base_url", "target").rstrip("/")
    auth = target.get("auth", {}) or {}

    raw_tests = _require(data, "tests", "profile")
    tests: list[TestCase] = []
    seen: set[str] = set()
    for i, t in enumerate(raw_tests):
        where = f"tests[{i}]"
        tid = _require(t, "id", where)
        if tid in seen:
            raise ProfileError(f"duplicate test id '{tid}'")
        seen.add(tid)
        tool = _require(t, "tool", where)
        if tool not in SUPPORTED_TOOLS:
            raise ProfileError(f"{where}: unsupported tool '{tool}' (supported: {sorted(SUPPORTED_TOOLS)})")
        gt = t.get("ground_truth")
        if gt not in (None, "vulnerable", "not_vulnerable"):
            raise ProfileError(f"{where}: ground_truth must be 'vulnerable' or 'not_vulnerable'")
        tests.append(
            TestCase(
                id=tid,
                tool=tool,
                category=_require(t, "category", where),
                params=t.get("params", {}) or {},
                ground_truth=gt,
                timeout=int(t.get("timeout", 300)),
            )
        )

    return Profile(name=name, base_url=base_url, auth=auth, tests=tests, source=path)
