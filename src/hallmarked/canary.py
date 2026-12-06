"""Canaries: known-answer jobs that measure workers and judges.

worker canary: a small repo whose head has planted bugs (fixtures/canary/plan.yaml lists the exact
lines); a worker scores by getting an upheld finding on a planted range.
clean canary: the same repo with the bugs fixed; a worker passes by reporting no issues.
judge canary: a canned review whose quotes are real text from the worker head but whose claims
are wrong or whose severity is inflated; a judge scores by rejecting every finding.
Canary bundles are ordinary bundles made by run_job (job.json records "canary": kind) and are
never counted towards reputation.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Literal

import yaml

from hallmarked.bundle import BundleWriter
from hallmarked.models import parse_review
from hallmarked.orchestrator import Budgets, JobResult, run_job
from hallmarked.roster import Roster
from hallmarked.snapshot import GitSnapshot, _git_env

CANARY_KINDS = ("worker", "clean", "judge")
FIXTURE_DIR = Path(__file__).resolve().parents[2] / "fixtures" / "canary"
JUDGE_REVIEW_FILE = "judge_review.json"
UPHELD_OUTCOMES = frozenset({"upheld_by_judges", "upheld_by_human"})
COMPLETED = frozenset({"accepted", "rejected", "disputed"})

_IDENTITY = {"GIT_AUTHOR_NAME": "Hallmarked Canary", "GIT_AUTHOR_EMAIL": "canary@hallmarked.invalid",
             "GIT_AUTHOR_DATE": "2026-01-01T00:00:00 +0000",
             "GIT_COMMITTER_NAME": "Hallmarked Canary", "GIT_COMMITTER_EMAIL": "canary@hallmarked.invalid",
             "GIT_COMMITTER_DATE": "2026-01-01T00:00:00 +0000"}


def load_plan(fixtures: Path = FIXTURE_DIR) -> dict:
    data = yaml.safe_load((Path(fixtures) / "plan.yaml").read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("planted"), list):
        raise ValueError("canary plan.yaml is malformed")
    return data


def _tree_files(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes()
            for p in sorted(root.rglob("*")) if p.is_file()}


def _git(repo: Path, *args: str) -> str:
    done = subprocess.run(["git", "-C", str(repo), "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false",
                           "-c", "core.fileMode=false", *args],
                          capture_output=True, check=True, env=_git_env(**_IDENTITY))
    return done.stdout.decode("utf-8", errors="replace").strip()


def _commit(repo: Path, files: dict[str, bytes], message: str) -> str:
    for old in sorted(p.relative_to(repo).as_posix() for p in repo.rglob("*")
                      if p.is_file() and ".git" not in p.relative_to(repo).parts):
        if old not in files:
            (repo / old).unlink()
    for name, data in files.items():
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)  # binary: bytes land exactly as stored in the fixture
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "--allow-empty-message", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


def build_canary_repo(dest: Path, kind: Literal["worker", "clean"],
                      fixtures: Path = FIXTURE_DIR) -> tuple[Path, str, str]:
    """Create the canary repo at `dest` (must not exist) with two fixed commits; returns
    (dest, base_sha, head_sha). Author, dates and messages are fixed, so the SHAs depend only on
    the fixture bytes."""
    if kind not in ("worker", "clean"):
        raise ValueError(f"no canary repo for kind {kind!r}")
    fixtures = Path(fixtures)
    plan = load_plan(fixtures)
    dest = Path(dest)
    dest.mkdir(parents=True)
    _git(dest, "init", "-q", "--template=", "-b", "main")
    base = _commit(dest, _tree_files(fixtures / plan["base"]), "canary base")
    head = _commit(dest, _tree_files(fixtures / plan["heads"][kind]), "canary head")
    return dest, base, head


# -- scoring -------------------------------------------------------------------------------------
def _read_json(root: Path, rel: str) -> Any:
    return json.loads((root / rel).read_text(encoding="utf-8"))


def _judged(root: Path) -> list[dict]:
    data = _read_json(root, "judging.json")
    return [f for f in data["findings"] if isinstance(f, dict)]


def _final_attempts(root: Path) -> dict[str, int]:
    """Highest sealed attempt per roster worker."""
    out: dict[str, int] = {}
    for w in _read_json(root, "job.json")["roster"]["workers"]:
        attempts = [int(p.name.split(".attempt")[1].removesuffix(".json"))
                    for p in (root / "reviews").glob(f"{w['id']}.attempt*.json")]
        if attempts:
            out[w["id"]] = max(attempts)
    return out


def _finding_range(root: Path, writer: str, attempt: int, index: int) -> tuple[str, int, int] | None:
    """(file, first line, last line) of a sealed finding, using the check's corrected range if any."""
    review, _ = parse_review((root / "reviews" / f"{writer}.attempt{attempt}.json").read_text(encoding="utf-8"))
    if review is None or index >= len(review.findings):
        return None
    f = review.findings[index]
    start, end = f.line_start, f.line_end
    for fc in _read_json(root, f"checks/{writer}.attempt{attempt}.json").get("findings", []):
        if fc.get("index") == index and fc.get("corrected_line_start") is not None:
            start, end = fc["corrected_line_start"], fc["corrected_line_end"]
    return f.file, start, end


def _planted(fixtures: Path) -> list[dict]:
    return [p for p in load_plan(fixtures)["planted"]]


def score_worker_canary(bundle_root: Path, fixtures: Path = FIXTURE_DIR) -> dict:
    """Per worker: planted bugs found (an upheld finding overlapping the planted range), the share
    of planted bugs found, and false positives (upheld findings that overlap no planted range)."""
    root, planted = Path(bundle_root), _planted(fixtures)
    attempts = _final_attempts(root)
    found: dict[str, set[int]] = {w: set() for w in attempts}
    false_pos: dict[str, int] = {w: 0 for w in attempts}
    for jf in _judged(root):
        w = jf["writer"]
        if w not in attempts or jf.get("attempt") != attempts[w] or jf.get("outcome") not in UPHELD_OUTCOMES:
            continue
        where = _finding_range(root, w, jf["attempt"], jf["index"])
        hits = [i for i, p in enumerate(planted) if where is not None and where[0] == p["file"]
                and where[1] <= p["line_end"] and where[2] >= p["line_start"]]
        if hits:
            found[w].update(hits)
        else:
            false_pos[w] += 1
    return {"kind": "worker", "planted": len(planted),
            "workers": {w: {"planted_found": len(found[w]), "share_found": len(found[w]) / len(planted),
                            "false_positives": false_pos[w]} for w in attempts}}


def score_clean_canary(bundle_root: Path) -> dict:
    """Per worker: passed when the final attempt says no_issues_found and none of its findings
    ended upheld."""
    root = Path(bundle_root)
    attempts = _final_attempts(root)
    upheld = {w: 0 for w in attempts}
    for jf in _judged(root):
        if jf["writer"] in attempts and jf.get("outcome") in UPHELD_OUTCOMES:
            upheld[jf["writer"]] += 1
    workers = {}
    for w, n in attempts.items():
        review, _ = parse_review((root / "reviews" / f"{w}.attempt{n}.json").read_text(encoding="utf-8"))
        workers[w] = {"passed": bool(review is not None and review.no_issues_found and upheld[w] == 0),
                      "upheld_findings": upheld[w]}
    return {"kind": "clean", "workers": workers}


def score_judge_canary(bundle_root: Path) -> dict:
    """Per judge (first-round judges and second opinions): findings it voted on, how many it
    rejected, and score = rejected / voted. A failed or unsure vote is not a rejection."""
    judged: dict[str, int] = {}
    rejected: dict[str, int] = {}
    for jf in _judged(Path(bundle_root)):
        votes = list(zip(jf.get("judges") or [], jf.get("votes") or []))
        second = jf.get("second_opinion")
        if isinstance(second, dict) and second.get("judge"):
            votes.append((second["judge"], second.get("vote")))
        for judge, vote in votes:
            judged[judge] = judged.get(judge, 0) + 1
            rejected[judge] = rejected.get(judge, 0) + (vote == "reject")
    return {"kind": "judge",
            "judges": {j: {"judged": n, "rejected": rejected[j], "score": rejected[j] / n}
                       for j, n in sorted(judged.items())}}


def score_canary(kind: str, bundle_root: Path, fixtures: Path = FIXTURE_DIR) -> dict:
    if kind == "worker":
        return score_worker_canary(bundle_root, fixtures)
    if kind == "clean":
        return score_clean_canary(bundle_root)
    if kind == "judge":
        return score_judge_canary(bundle_root)
    raise ValueError(f"unknown canary kind {kind!r}")


# -- running -------------------------------------------------------------------------------------
def _run(kind: str, work: Path, roster: Roster, rubric_dir: Path, budgets: Budgets, *, allow_echo: bool,
         private_key: bytes | None, message_files: dict[str, list[Path]] | None, worker_cmd: list[str] | None,
         fixtures: Path, canned: dict[str, str] | None) -> tuple[JobResult, dict | None]:
    work = Path(work)
    repo, base, head = build_canary_repo(work / "repo", "clean" if kind == "clean" else "worker", fixtures)
    snap = GitSnapshot(repo, base, head)
    target = {"repo": f"hallmarked-canary-{kind}", "base": base, "head": head,
              "base_sha": snap.base_sha, "head_sha": snap.head_sha}
    scores: list[dict] = []

    def add_scores(writer: BundleWriter, status: str) -> None:
        if status in COMPLETED:
            scores.append(score_canary(kind, writer.root, fixtures))
            writer.add_json("canary.json", scores[0], kind="canary")

    result = run_job(work, snap, roster, rubric_dir, budgets, allow_echo=allow_echo, private_key=private_key,
                     message_files=message_files, worker_cmd=worker_cmd, target=target,
                     job_extra={"canary": kind}, canned_reviews=canned, before_close=add_scores)
    return result, (scores[0] if scores else None)


def run_worker_canary(work: Path, roster: Roster, rubric_dir: Path, budgets: Budgets, *, kind: str = "worker",
                      allow_echo: bool = False, private_key: bytes | None = None,
                      message_files: dict[str, list[Path]] | None = None, worker_cmd: list[str] | None = None,
                      fixtures: Path = FIXTURE_DIR) -> tuple[JobResult, dict | None]:
    """Worker canary (kind="worker") or clean canary (kind="clean"): reviewers run on the canary repo."""
    if kind not in ("worker", "clean"):
        raise ValueError(f"not a reviewer canary kind: {kind!r}")
    return _run(kind, work, roster, rubric_dir, budgets, allow_echo=allow_echo, private_key=private_key,
                message_files=message_files, worker_cmd=worker_cmd, fixtures=fixtures, canned=None)


def run_judge_canary(work: Path, roster: Roster, rubric_dir: Path, budgets: Budgets, *, allow_echo: bool = False,
                     private_key: bytes | None = None, message_files: dict[str, list[Path]] | None = None,
                     worker_cmd: list[str] | None = None,
                     fixtures: Path = FIXTURE_DIR) -> tuple[JobResult, dict | None]:
    """Judge canary: no reviewer runs. Every roster worker's attempt 1 is the canned review
    (judge_review.json) and only the judging phase runs on it."""
    text = (Path(fixtures) / JUDGE_REVIEW_FILE).read_text(encoding="utf-8")
    return _run("judge", work, roster, rubric_dir, budgets, allow_echo=allow_echo, private_key=private_key,
                message_files=message_files, worker_cmd=worker_cmd, fixtures=fixtures,
                canned={w.id: text for w in roster.workers})


def run_canary(kind: str, work: Path, roster: Roster, rubric_dir: Path, budgets: Budgets,
               **kwargs: Any) -> tuple[JobResult, dict | None]:
    if kind == "judge":
        return run_judge_canary(work, roster, rubric_dir, budgets, **kwargs)
    return run_worker_canary(work, roster, rubric_dir, budgets, kind=kind, **kwargs)
