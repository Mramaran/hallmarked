"""Final-review fix wave for plan 3: second-opinion homes, judge memory, out_name ids."""
import hashlib
import json
from pathlib import Path

import pytest

from conftest import BASE, HEAD, RUBRIC_DIR
from hallmarked.bundle import BundleWriter
from hallmarked.judging import JudgeCall
from hallmarked.orchestrator import Budgets, _Job
from hallmarked.roster import Roster, WorkerSpec
from hallmarked.signing import generate_keypair
from hallmarked.snapshot import GitSnapshot
from hallmarked import worker as worker_mod
from hallmarked.worker import WorkerSetupError, out_name, prepare_home


def spec(i, provider="echo", model=None):
    return WorkerSpec(id=i, provider=provider, model=model or f"echo-{i}")


@pytest.fixture
def snap(make_repo):
    repo, base, head = make_repo(BASE, HEAD)
    return GitSnapshot(repo, base, head)


def _job(tmp_path, snap, ros, offline=True):
    job_dir = tmp_path / "job"
    job_dir.mkdir()
    priv, _ = generate_keypair()
    job = _Job(job_dir, snap, ros, RUBRIC_DIR, Budgets(), priv, None, ["false"], offline=offline)
    writer = BundleWriter(job_dir / "bundle", {"id": "j", "checks_version": "1",
                                               "rubric": job.rubric.model_dump()})
    return job, writer, priv


def _fake_setup(monkeypatch):
    prepared: list[tuple[str, str, str]] = []

    def fake_prepare(home, provider, model, skill_dir, **k):
        prepared.append((Path(home).name, Path(skill_dir).name, k.get("role", "reviewer")))

    monkeypatch.setattr("hallmarked.orchestrator.prepare_home", fake_prepare)
    monkeypatch.setattr("hallmarked.orchestrator.preflight",
                        lambda home, **k: {"ok": True, "summary": {}, "failed_checks": []})
    return prepared


# -- I1: second-opinion homes are prepared and preflighted up front ------------------------------

def test_preflight_includes_reviewer_judge_homes_for_a_two_judge_roster(tmp_path, snap, monkeypatch):
    prepared = _fake_setup(monkeypatch)
    ros = Roster(workers=[spec("w1"), spec("w2")], judges=[spec("j1"), spec("j2")])
    job, writer, priv = _job(tmp_path, snap, ros)
    assert job._preflight_all(writer) == []
    assert sorted(prepared) == sorted([
        ("w1", "code-review", "reviewer"), ("w2", "code-review", "reviewer"),
        ("j1.judge", "judge", "judge"), ("j2.judge", "judge", "judge"),
        ("w1.judge", "judge", "judge"), ("w2.judge", "judge", "judge")])
    writer.close(priv)
    assert (writer.root / "preflight" / "w1.judge.json").is_file()
    assert (writer.root / "preflight" / "w1.json").is_file()


def test_judge_canary_path_preflights_reviewer_judge_homes(tmp_path, snap, monkeypatch):
    prepared = _fake_setup(monkeypatch)
    ros = Roster(workers=[spec("w1"), spec("w2")], judges=[spec("j1"), spec("j2")])
    job, writer, priv = _job(tmp_path, snap, ros)
    assert job._preflight_all(writer, reviewers=False) == []
    assert sorted(h for h, _, _ in prepared) == ["j1.judge", "j2.judge", "w1.judge", "w2.judge"]


def test_only_possible_second_opinions_get_judge_homes(tmp_path, snap, monkeypatch):
    prepared = _fake_setup(monkeypatch)
    ros = Roster(workers=[spec("w1"), spec("w2")], judges=[spec("j1"), spec("j2"), spec("j3")])
    job, writer, priv = _job(tmp_path, snap, ros)
    assert job._preflight_all(writer) == []
    assert not any(h.startswith("w") and h.endswith(".judge") for h, _, _ in prepared)


def test_judge_spec_says_home_is_prepared(tmp_path, snap, monkeypatch):
    ros = Roster(workers=[spec("w1"), spec("w2")], judges=[spec("j1"), spec("j2")])
    job, writer, priv = _job(tmp_path, snap, ros)
    seen = {}
    monkeypatch.setattr(job, "_spawn", lambda w, attempt, name, s: seen.update(s) or None)
    job._launch_judge(JudgeCall(judge=ros.workers[1], name="w2.w1.attempt1.second.chunk0", writer="w1",
                                attempt=1, indexes=[0], message="m", second=True))
    assert seen["home_prepared"] is True


def test_worker_never_prepares_a_home_the_spec_says_is_prepared(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(worker_mod, "prepare_home", lambda *a, **k: calls.append(a))
    job = tmp_path / "job"
    s = {"job_dir": str(job), "worker": "w2", "attempt": 1, "provider": "echo", "model": "m",
         "rubric_dir": str(RUBRIC_DIR), "skill_dir": str(RUBRIC_DIR / "judge"), "role": "judge",
         "message": "m", "out_name": "w2.w1.attempt1.second.chunk0", "home": str(job / "homes" / "w2.judge"),
         "home_prepared": True}
    with pytest.raises(WorkerSetupError, match="not prepared"):
        worker_mod.run_spec(s, {})
    assert calls == []


# -- MEM: judge homes run with OpenMinion memory disabled ----------------------------------------

def _prepared_home(tmp_path, skill_dir: Path) -> Path:
    home = tmp_path / "h"
    (home / ".openminion").mkdir(parents=True)
    (home / ".openminion" / "agents.json").write_text(json.dumps({
        "runtime": {"memory_enabled": True},
        "system": {"runtime": {"memory_enabled": True, "memory_dynamic_retrieval_enabled": True}}}))
    sha = hashlib.sha256((skill_dir / "SKILL.md").read_text(encoding="utf-8").encode()).hexdigest()
    (home / ".hallmarked-prepared.json").write_text(json.dumps({"skill_sha256": sha, "skill_version_hash": "v"}))
    return home


def test_judge_home_has_memory_disabled(tmp_path):
    home = _prepared_home(tmp_path, RUBRIC_DIR / "judge")
    prepare_home(home, "echo", "m", RUBRIC_DIR / "judge", role="judge")
    cfg = json.loads((home / ".openminion" / "agents.json").read_text())
    assert cfg["runtime"]["memory_enabled"] is False
    assert cfg["runtime"]["memory_dynamic_retrieval_enabled"] is False
    assert "memory_enabled" not in cfg["system"]["runtime"]
    assert "memory_dynamic_retrieval_enabled" not in cfg["system"]["runtime"]


def test_reviewer_home_memory_untouched(tmp_path):
    home = _prepared_home(tmp_path, RUBRIC_DIR)
    prepare_home(home, "echo", "m", RUBRIC_DIR)
    assert json.loads((home / ".openminion" / "agents.json").read_text())["runtime"]["memory_enabled"] is True


# -- T1: out_name accepts every roster id --------------------------------------------------------

@pytest.mark.parametrize("wid", ["_a", "-a", "a"])
def test_out_name_accepts_roster_ids(wid):
    WorkerSpec(id=wid, provider="echo", model="m")
    assert out_name({"worker": wid, "attempt": 1}) == f"{wid}.attempt1"
    assert out_name({"worker": wid, "attempt": 1, "out_name": f"j1.{wid}.attempt1.chunk0"})


@pytest.mark.parametrize("bad", [".", "..", "a/b", "../a", ".a", ""])
def test_out_name_still_rejects_traversal(bad):
    with pytest.raises(WorkerSetupError):
        out_name({"worker": "w", "attempt": 1, "out_name": bad or "/"})


def test_ids_with_leading_underscore_or_dash_work_end_to_end(tmp_path, snap, monkeypatch):
    from test_verify_judging import A, _fake_spawn, review_json, verdict_json
    from hallmarked.orchestrator import run_job
    from hallmarked.verify import verify_bundle
    _fake_setup(monkeypatch)
    monkeypatch.setattr("hallmarked.orchestrator._Job._spawn", _fake_spawn)
    priv, pub = generate_keypair()
    msgs = tmp_path / "msgs"
    msgs.mkdir()

    def put(name, text):
        (msgs / name).write_text(text, encoding="utf-8")
        return [msgs / name]

    files = {"_a": put("a", review_json(A)), "-a": put("b", review_json(A))}
    for j in ("_j", "-j"):
        for w in ("_a", "-a"):
            files[f"{j}.{w}.attempt1.chunk0"] = put(f"{j}{w}", verdict_json({0: "uphold"}))
    ros = Roster(workers=[spec("_a"), spec("-a")], judges=[spec("_j"), spec("-j")])
    res = run_job(tmp_path / "job", snap, ros, RUBRIC_DIR, Budgets(), allow_echo=True, private_key=priv,
                  message_files=files)
    assert res.status == "accepted", res
    rep = verify_bundle(res.bundle_root, pub)
    assert rep.ok, rep.failures
    for wid in ("_a", "-a"):
        assert out_name({"worker": wid, "attempt": 1}) == f"{wid}.attempt1"
