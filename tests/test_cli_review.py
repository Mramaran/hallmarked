import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from conftest import BASE, HEAD, RUBRIC_DIR, review_with
from hallmarked.cli import app

runner = CliRunner()
ROSTER = "workers:\n  - {id: w1, provider: echo, model: echo-a}\n  - {id: w2, provider: echo, model: echo-b}\n"


def hallmarked_verify(bundle: Path, pub: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "hallmarked.cli", "verify", str(bundle),
                           "--public-key", str(pub)], capture_output=True, text=True)


@pytest.fixture
def env(tmp_path, make_repo):
    repo, base, head = make_repo(BASE, HEAD)
    keys = tmp_path / "keys"
    res = runner.invoke(app, ["keygen", "--out", str(keys)])
    assert res.exit_code == 0
    roster = tmp_path / "roster.yaml"
    roster.write_text(ROSTER, encoding="utf-8")
    return repo, base, head, keys, roster


def base_args(env, out, *extra):
    repo, base, head, keys, roster = env
    return ["review", "--repo", str(repo), "--base", base, "--head", head, "--roster", str(roster),
            "--rubric", str(RUBRIC_DIR), "--out", str(out), "--key", str(keys / "hallmarked.key"), *extra]


def test_offline_review_accepted_and_verifies(tmp_path, env):
    good = tmp_path / "good.txt"
    good.write_text(review_with(), encoding="utf-8")
    out = tmp_path / "job"
    res = runner.invoke(app, base_args(env, out, "--allow-echo", "--message-file", f"w1={good}",
                                       "--message-file", f"w2={good}"))
    assert res.exit_code == 0, res.output
    lines = res.output.splitlines()
    assert lines[0] == "OFFLINE (echo) run"
    assert any(l.startswith("w1 1 ") and "passed 1" in l for l in lines)
    assert any(l.startswith("w2 1 ") for l in lines)
    assert any("accepted" in l for l in lines)
    assert f"bundle: {out / 'bundle'}" in res.output
    assert "root hash:" in res.output
    done = hallmarked_verify(out / "bundle", env[3] / "hallmarked.pub")
    assert done.returncode == 0, done.stdout + done.stderr


def test_echo_without_flag_is_blocked_and_verifies(tmp_path, env):
    out = tmp_path / "job"
    res = runner.invoke(app, base_args(env, out))
    assert res.exit_code == 3, res.output
    assert "blocked" in res.output
    assert "OFFLINE" not in res.output
    done = hallmarked_verify(out / "bundle", env[3] / "hallmarked.pub")
    assert done.returncode == 0, done.stdout + done.stderr


def test_usage_errors(tmp_path, env):
    f = tmp_path / "m.txt"
    f.write_text("x", encoding="utf-8")
    existing = tmp_path / "exists"
    existing.mkdir()
    cases = [
        base_args(env, tmp_path / "a", "--message-file", f"w1={f}"),  # without --allow-echo
        base_args(env, tmp_path / "b", "--allow-echo", "--message-file", "nope"),
        base_args(env, tmp_path / "b2", "--allow-echo", "--message-file", f"zz={f}"),
        base_args(env, existing),
        base_args(env, tmp_path / "c", "--base-branch", "main"),  # only with --pr
        ["review", "--roster", str(env[4]), "--out", str(tmp_path / "d")],  # no target
        ["review", "--pr", "a/b#1", "--repo", str(env[0]), "--roster", str(env[4]), "--out", str(tmp_path / "e")],
        ["review", "--pr", "not-a-target", "--roster", str(env[4]), "--out", str(tmp_path / "f")],
    ]
    for args in cases:
        res = runner.invoke(app, args)
        assert res.exit_code == 2, (args, res.output)
        assert "Traceback" not in res.output
    assert not (tmp_path / "a").exists()


def test_unexpected_orchestrator_error_is_one_line(tmp_path, env, monkeypatch):
    import hallmarked.cli as cli

    def boom(*a, **k):
        raise RuntimeError("kaboom\nsecond line")

    monkeypatch.setattr(cli, "run_job", boom)
    out = tmp_path / "job"
    res = runner.invoke(app, base_args(env, out, "--allow-echo"))
    assert res.exit_code == 2
    assert "job failed: RuntimeError: kaboom second line (bundle at" in res.output
    assert "incomplete and will not verify)" in res.output
    assert "Traceback" not in res.output
