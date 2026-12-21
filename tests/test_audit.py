import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent))

from audit import cli  # noqa: E402
from audit.dvwa_session import DvwaAuthError, login  # noqa: E402
from audit.profile import ProfileError, load_profile  # noqa: E402
from audit.runner import run_command  # noqa: E402
from audit.storage import redact  # noqa: E402
from audit.tools import build_command  # noqa: E402

import fake_dvwa  # noqa: E402

PROFILE = ROOT / "profiles" / "dvwa-low.yaml"


@pytest.fixture(scope="module")
def dvwa():
    server, url = fake_dvwa.start()
    yield url
    server.shutdown()


# ---------- profile ----------

def test_profile_loads():
    p = load_profile(PROFILE)
    assert p.name == "dvwa-low"
    assert p.host == "127.0.0.1" and p.port == 80
    assert {t.tool for t in p.tests} == {"hydra", "sqlmap"}


def test_profile_rejects_unknown_tool(tmp_path):
    f = tmp_path / "bad.yaml"
    f.write_text("name: x\ntarget: {base_url: http://a}\ntests:\n  - {id: t, tool: nikto, category: c}\n")
    with pytest.raises(ProfileError, match="unsupported tool"):
        load_profile(f)


def test_profile_rejects_duplicate_ids(tmp_path):
    f = tmp_path / "bad.yaml"
    f.write_text("name: x\ntarget: {base_url: http://a}\ntests:\n"
                 "  - {id: t, tool: hydra, category: c}\n  - {id: t, tool: sqlmap, category: c}\n")
    with pytest.raises(ProfileError, match="duplicate"):
        load_profile(f)


# ---------- command builders ----------

def test_hydra_command_syntax(tmp_path):
    p = load_profile(PROFILE)
    test = next(t for t in p.tests if t.tool == "hydra")
    argv = build_command(p, test, "PHPSESSID=abc; security=low", tmp_path)
    form = argv[-1]
    assert argv[0] == "hydra" and argv[-2] == "http-get-form"
    assert "H=Cookie\\: PHPSESSID=abc; security=low" in form   # escaped colon
    assert form.endswith(":F=Username and/or password incorrect.")  # failure condition LAST
    assert argv[argv.index("-s") + 1] == "80"


def test_sqlmap_command(tmp_path):
    p = load_profile(PROFILE)
    test = next(t for t in p.tests if t.tool == "sqlmap")
    argv = build_command(p, test, "PHPSESSID=abc; security=low", tmp_path)
    assert "--batch" in argv and "--flush-session" in argv
    assert argv[argv.index("-u") + 1] == "http://127.0.0.1/vulnerabilities/sqli/?id=1&Submit=Submit"
    assert argv[argv.index("--cookie") + 1] == "PHPSESSID=abc; security=low"


# ---------- runner ----------

def test_runner_captures_output():
    r = run_command([sys.executable, "-c", "import sys; print('hi'); print('err', file=sys.stderr); sys.exit(3)"], 10)
    assert r.status == "completed" and r.returncode == 3
    assert r.stdout.strip() == "hi" and r.stderr.strip() == "err"


def test_runner_timeout():
    r = run_command([sys.executable, "-c", "import time; print('start', flush=True); time.sleep(5)"], 1)
    assert r.status == "timeout"


def test_runner_missing_tool():
    r = run_command(["definitely-not-a-real-tool-xyz"], 5)
    assert r.status == "tool_missing"


def test_redact():
    assert redact("Cookie: PHPSESSID=abc123; security=low") == "Cookie: PHPSESSID=<redacted>; security=low"


# ---------- DVWA session ----------

def test_dvwa_login_ok(dvwa):
    cookie = login(dvwa, "admin", "password", "low")
    assert cookie.startswith("PHPSESSID=") and cookie.endswith("; security=low")


def test_dvwa_login_bad_password(dvwa):
    with pytest.raises(DvwaAuthError):
        login(dvwa, "admin", "wrong")


# ---------- end to end (fake tool) ----------

def test_cli_end_to_end(tmp_path, monkeypatch, dvwa):
    profile = tmp_path / "p.yaml"
    profile.write_text(
        f"name: e2e\ntarget:\n  base_url: {dvwa}\n  auth: {{type: dvwa}}\n"
        "tests:\n  - id: bf\n    tool: hydra\n    category: brute_force\n    ground_truth: vulnerable\n"
        "    params: {path: /x, fail_string: nope, wordlist: w.txt}\n"
    )
    # Replace the real hydra with a script that echoes its arguments
    fake = tmp_path / "bin" / "hydra"
    fake.parent.mkdir()
    fake.write_text(f"#!{sys.executable}\nimport sys\nprint('[80][http-get-form] login: admin   password: password')\nprint(sys.argv[-1])\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake.parent}:{__import__('os').environ['PATH']}")

    rc = cli.main(["--profile", str(profile), "--out", str(tmp_path / "runs")])
    assert rc == 0
    run_dir = next((tmp_path / "runs").iterdir())
    summary = json.loads((run_dir / "summary.json").read_text())
    assert summary["tests"][0]["status"] == "completed"
    stdout = (run_dir / "bf" / "stdout.txt").read_text()
    assert "password: password" in stdout
    assert "PHPSESSID=<redacted>; security=low" in stdout  # session id never written to disk
    assert (run_dir / "run.log").exists()
