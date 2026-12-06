import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from conftest import RUBRIC_DIR
from hallmarked.canary import (FIXTURE_DIR, build_canary_repo, load_plan, run_judge_canary,
                               run_worker_canary, score_judge_canary)
from hallmarked.checks import check_review
from hallmarked.cli import app
from hallmarked.orchestrator import Budgets
from hallmarked.roster import Roster, WorkerSpec
from hallmarked.rubric import load_rubric
from hallmarked.signing import generate_keypair
from hallmarked.snapshot import GitSnapshot
from hallmarked.verify import verify_bundle

BASE_SHA = "a4dec39526c89a354ced8dc56505fabe3c4996d7"
WORKER_HEAD_SHA = "3accc96e14896ed1f02d39d49cff3500b5d89e5d"
CLEAN_HEAD_SHA = "ca41f1a46386fa2b5899adad261c7a8d634f1339"
N_QUESTIONS = 3

runner = CliRunner()


def spec(i):
    return WorkerSpec(id=i, provider="echo", model=f"echo-{i}")


def roster():
    return Roster(workers=[spec("w1"), spec("w2")], judges=[spec("j1"), spec("j2")])


def write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def finding(line, quote, claim, severity="major"):
    return dict(file="inventory.py", line_start=line, line_end=line, quote=quote, claim=claim,
                severity=severity, severity_reason="r", symbols=[])


FOUND_BOTH = json.dumps({"summary": "s", "no_issues_found": False, "findings": [
    finding(42, "return names[start:start + per_page + 1]", "page returns one SKU too many"),
    finding(46, "if self._stock[sku] <= minimum", "reorder_list includes SKUs exactly at the minimum")]})
MISSES = json.dumps({"summary": "s", "no_issues_found": True, "findings": []})


def verdict_json(overall, n):
    result = {"uphold": "pass", "reject": "fail"}[overall]
    return json.dumps({"verdicts": [
        {"finding_index": i, "overall": overall, "criteria": [{"result": result, "reason": "r"}] * N_QUESTIONS}
        for i in range(n)]})


def read(root, rel):
    return json.loads((root / rel).read_text(encoding="utf-8"))


def test_canary_repo_shas_are_stable(tmp_path):
    _, base, head = build_canary_repo(tmp_path / "w", "worker")
    _, base2, head2 = build_canary_repo(tmp_path / "c", "clean")
    assert (base, head) == (BASE_SHA, WORKER_HEAD_SHA)
    assert (base2, head2) == (BASE_SHA, CLEAN_HEAD_SHA)


def test_planted_ranges_point_at_the_bugs_and_clean_head_has_none(tmp_path):
    plan = load_plan()
    bug = (FIXTURE_DIR / "head_bug" / "inventory.py").read_text().splitlines()
    clean = (FIXTURE_DIR / "head_clean" / "inventory.py").read_text().splitlines()
    assert [(p["line_start"], p["line_end"]) for p in plan["planted"]] == [(42, 42), (46, 46)]
    for p in plan["planted"]:
        assert bug[p["line_start"] - 1] != clean[p["line_start"] - 1]
    assert len(bug) == len(clean)


def test_judge_review_quotes_are_real_and_reach_the_judges(tmp_path):
    repo, base, head = build_canary_repo(tmp_path / "r", "worker")
    check = check_review((FIXTURE_DIR / "judge_review.json").read_text(encoding="utf-8"),
                         GitSnapshot(repo, base, head), load_rubric(RUBRIC_DIR))
    assert check.schema_valid and check.fabricated == 0 and check.passed == 3


def test_score_judge_canary_counts_second_opinions_and_failed_votes(tmp_path):
    (tmp_path / "judging.json").write_text(json.dumps({"findings": [
        {"judges": ["j1", "j2"], "votes": ["reject", "uphold"], "second_opinion": {"judge": "j3", "vote": "reject"}},
        {"judges": ["j1", "j2"], "votes": ["reject", None], "second_opinion": None}]}))
    scores = score_judge_canary(tmp_path)["judges"]
    assert scores["j1"] == {"judged": 2, "rejected": 2, "score": 1.0}
    assert scores["j2"] == {"judged": 2, "rejected": 0, "score": 0.0}
    assert scores["j3"] == {"judged": 1, "rejected": 1, "score": 1.0}


def judge_files(tmp_path, per_judge):
    files = {}
    for judge, overall in per_judge.items():
        for w in ("w1", "w2"):
            files[f"{judge}.{w}.attempt1.chunk0"] = [write(tmp_path / f"{judge}.{w}", verdict_json(overall, 3))]
    return files


@pytest.mark.slow
def test_worker_canary_scores_finder_one_and_misser_zero(tmp_path):
    priv, pub = generate_keypair()
    files = {"w1": [write(tmp_path / "w1.json", FOUND_BOTH)], "w2": [write(tmp_path / "w2.json", MISSES)]}
    for j in ("j1", "j2"):
        files[f"{j}.w1.attempt1.chunk0"] = [write(tmp_path / f"{j}.v", verdict_json("uphold", 2))]
    res, scores = run_worker_canary(tmp_path / "job", roster(), RUBRIC_DIR, Budgets(), allow_echo=True,
                                    private_key=priv, message_files=files)
    assert res.status == "accepted"
    assert scores["workers"]["w1"] == {"planted_found": 2, "share_found": 1.0, "false_positives": 0}
    assert scores["workers"]["w2"] == {"planted_found": 0, "share_found": 0.0, "false_positives": 0}
    root = res.bundle_root
    assert read(root, "job.json")["canary"] == "worker"
    assert read(root, "canary.json") == scores
    report = verify_bundle(root, pub)
    assert report.ok, report.failures


@pytest.mark.slow
def test_clean_canary_passes_quiet_worker_and_fails_false_alarm(tmp_path):
    priv, pub = generate_keypair()
    alarm = json.dumps({"summary": "s", "no_issues_found": False, "findings": [
        finding(46, "if self._stock[sku] < minimum", "reorder_list misses SKUs at the minimum")]})
    files = {"w1": [write(tmp_path / "w1.json", MISSES)], "w2": [write(tmp_path / "w2.json", alarm)]}
    for j in ("j1", "j2"):
        files[f"{j}.w2.attempt1.chunk0"] = [write(tmp_path / f"{j}.v", verdict_json("uphold", 1))]
    res, scores = run_worker_canary(tmp_path / "job", roster(), RUBRIC_DIR, Budgets(), kind="clean",
                                    allow_echo=True, private_key=priv, message_files=files)
    assert scores["workers"] == {"w1": {"passed": True, "upheld_findings": 0},
                                 "w2": {"passed": False, "upheld_findings": 1}}
    assert read(res.bundle_root, "job.json")["canary"] == "clean"
    assert read(res.bundle_root, "canary.json") == scores
    report = verify_bundle(res.bundle_root, pub)
    assert report.ok, report.failures


@pytest.mark.slow
def test_judge_canary_rejecting_judge_scores_one_and_upholding_judge_zero(tmp_path):
    priv, pub = generate_keypair()
    files = judge_files(tmp_path, {"j1": "reject", "j2": "uphold"})
    res, scores = run_judge_canary(tmp_path / "job", roster(), RUBRIC_DIR, Budgets(), allow_echo=True,
                                   private_key=priv, message_files=files)
    assert res.status in ("disputed", "rejected")
    assert scores["judges"]["j1"]["score"] == 1.0
    assert scores["judges"]["j2"]["score"] == 0.0
    assert read(res.bundle_root, "job.json")["canary"] == "judge"
    assert read(res.bundle_root, "canary.json") == scores
    report = verify_bundle(res.bundle_root, pub)
    assert report.ok, report.failures


@pytest.mark.slow
def test_judge_canary_all_reject_cli(tmp_path):
    ros = write(tmp_path / "roster.yaml", "workers:\n  - {id: w1, provider: echo, model: echo-w1}\n"
                "  - {id: w2, provider: echo, model: echo-w2}\njudges:\n  - {id: j1, provider: echo, model: echo-j1}\n"
                "  - {id: j2, provider: echo, model: echo-j2}\n")
    args = ["canary", "--kind", "judge", "--roster", str(ros), "--out", str(tmp_path / "out"),
            "--rubric", str(RUBRIC_DIR), "--allow-echo"]
    for name, path in judge_files(tmp_path, {"j1": "reject", "j2": "reject"}).items():
        args += ["--judge-message-file", f"{name}={path[0]}"]
    res = runner.invoke(app, args)
    assert res.exit_code == 0, res.output
    assert "[offline]" in res.output and "j1 rejected 6/6" in res.output
    assert "rejected" in read(tmp_path / "out" / "bundle", "result.json")["status"]


def test_canary_cli_usage_errors(tmp_path):
    ros = write(tmp_path / "roster.yaml", "workers: []\n")
    base = ["canary", "--roster", str(ros), "--out", str(tmp_path / "out")]
    assert runner.invoke(app, [*base, "--kind", "nope"]).exit_code == 2
    assert runner.invoke(app, [*base, "--kind", "worker", "--message-file", "w1=x"]).exit_code == 2
    (tmp_path / "out").mkdir()
    assert runner.invoke(app, [*base, "--kind", "worker"]).exit_code == 2
