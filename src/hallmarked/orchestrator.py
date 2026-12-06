"""Job runner: a fixed sequence of plain-Python steps; no model decides control flow.

Order: roster rules -> snapshot data read from git (a git failure blocks the job before any paid
call) -> prepare and preflight every worker home -> snapshot written -> attempt 1 for all
workers (concurrent within per-provider limits) -> record each finished attempt on this thread
(reply, sealed review, check) -> attempt 2 for workers whose review is not mechanically
acceptable, with feedback from their own failed checks only -> status -> close and sign.

Working state lives in the job dir (homes/, specs/, out/, logs/, findings/); the evidence bundle
is written to <job_dir>/bundle, which must not exist yet.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from hallmarked.bundle import BundleWriter
from hallmarked.checks import CHECKS_VERSION, check_review
from hallmarked.findings import FindingsLog, openminion_version, scrub
from hallmarked.models import ReviewCheck, parse_review
from hallmarked.reply import extract_review_text, record_reply
from hallmarked.roster import Roster, WorkerSpec, check_roster, preflight
from hallmarked.rubric import load_rubric, rubric_hash
from hallmarked.snapshot import GitError, GitSnapshot
from hallmarked.worker import clean_env, prepare_home

ORCHESTRATOR_LOG = "orchestrator"
_POLL_S = 0.1
_ERR_MAX = 1000


@dataclass(frozen=True)
class Budgets:
    max_model_calls: int = 60
    max_tokens: int = 400_000
    wall_clock_s: float = 1800
    max_attempts: int = 2
    worker_timeout_s: float = 900
    preflight_timeout_s: float = 600


def turn_timeout_for(worker_timeout_s: float) -> float:
    """agent.run timeout: 30 s under the worker's kill timeout, never below 30 s."""
    return max(30, worker_timeout_s - 30)


def max_steps_for(budgets: "Budgets", workers: int) -> int:
    """runtime.agent_loop_max_steps per worker home, so one turn cannot use the whole call budget."""
    return max(4, budgets.max_model_calls // (max(1, workers) * max(1, budgets.max_attempts)))


@dataclass(frozen=True)
class ReviewSummary:
    worker: str
    attempt: int
    schema_valid: bool
    mechanically_acceptable: bool
    passed: int
    fabricated: int
    unsupported: int
    error: str | None = None


@dataclass(frozen=True)
class JobResult:
    status: str  # accepted | rejected | blocked | budget_exceeded
    bundle_root: Path
    root_hash: str
    reviews: list[ReviewSummary]


@dataclass
class _Run:
    worker: WorkerSpec
    attempt: int
    proc: subprocess.Popen
    started: float
    log_fh: Any


def build_feedback(check: ReviewCheck) -> str:
    """Revision feedback built only from this attempt's own check."""
    lines = ["Your previous review failed these mechanical checks:"]
    if not check.schema_valid:
        lines.append(f"- schema: {check.schema_error}")
    for fc in check.findings:
        for o in fc.outcomes:
            if not o.passed:
                lines.append(f"- finding {fc.index} ({fc.status.value}): {o.name}: {o.detail}")
    lines.append(f"- result: {check.passed} finding(s) passed, {check.fabricated} fabricated, "
                 f"{check.unsupported} unsupported; the review is not mechanically acceptable")
    return "\n".join(lines)


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _usage(stats: Any) -> tuple[int, int]:
    if not isinstance(stats, dict):
        return 0, 0
    return _count(stats.get("llm_calls")), _count(stats.get("input_tokens")) + _count(stats.get("output_tokens"))


def _kill(proc: subprocess.Popen) -> None:
    try:
        if hasattr(os, "killpg"):
            os.killpg(proc.pid, signal.SIGKILL)  # start_new_session: the group id is the pid
        else:
            proc.kill()
    except (ProcessLookupError, PermissionError):
        pass
    proc.wait()


def _read_jsonl(path: Path) -> list[Any]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    out: list[Any] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except ValueError:
            out.append({"unparsed": line})
    return out


class _Job:
    def __init__(self, job_dir: Path, snapshot: GitSnapshot, roster: Roster, rubric_dir: Path,
                 budgets: Budgets, private_key: bytes | None, message_files: dict[str, list[Path]] | None,
                 worker_cmd: list[str]):
        self.job_dir, self.snapshot, self.roster = job_dir, snapshot, roster
        self.rubric_dir, self.budgets, self.private_key = rubric_dir, budgets, private_key
        self.message_files = message_files or {}
        self.worker_cmd = worker_cmd
        self.rubric = load_rubric(rubric_dir)
        self.log = FindingsLog(job_dir / "findings" / f"{ORCHESTRATOR_LOG}.jsonl")
        self.summaries: list[ReviewSummary] = []
        self.model_calls = 0
        self.tokens = 0
        self.t0 = time.monotonic()

    # -- bundle helpers ------------------------------------------------------
    def _finish(self, writer: BundleWriter, status: str, reasons: list[str],
                stopped_by: str | None = None) -> JobResult:
        for w in self.roster.workers:
            path = self.job_dir / "findings" / f"{w.id}.jsonl"
            if path.is_file():
                writer.add_json(f"findings/{w.id}.json", {"lines": _read_jsonl(path)}, kind="findings")
        writer.add_json(f"findings/{ORCHESTRATOR_LOG}.json",
                        {"lines": _read_jsonl(self.log.path)}, kind="findings")
        writer.add_json("result.json", {
            "status": status, "reasons": reasons,
            "budget": {"model_calls": self.model_calls, "tokens": self.tokens,
                       "elapsed_s": round(time.monotonic() - self.t0, 3), "stopped_by": stopped_by},
            "reviews": [asdict(s) for s in self.summaries]}, kind="result")
        root_hash = writer.close(self.private_key)
        return JobResult(status=status, bundle_root=writer.root, root_hash=root_hash,
                         reviews=list(self.summaries))

    def _preflight_all(self, writer: BundleWriter) -> list[str]:
        reasons = []
        max_steps = max_steps_for(self.budgets, len(self.roster.workers))
        for w in self.roster.workers:
            home = self.job_dir / "homes" / w.id
            try:
                with self.log.call("setup", "prepare_home", w.provider, w.model):
                    prepare_home(home, w.provider, w.model, self.rubric_dir, log=self.log, max_steps=max_steps)
            except Exception as exc:  # noqa: BLE001 - becomes a blocked reason, never a crash
                result = {"ok": False, "summary": {}, "failed_checks": [],
                          "reason": scrub(f"prepare_home failed: {type(exc).__name__}: {exc}")[:_ERR_MAX]}
            else:
                with self.log.call("preflight", "doctor --check-turn", w.provider, w.model) as rec:
                    result = preflight(home, timeout_s=self.budgets.preflight_timeout_s, provider=w.provider)
                    rec["message"] = result.get("reason")
            writer.add_json(f"preflight/{w.id}.json", result, kind="preflight")
            if not result.get("ok"):
                reasons.append(f"preflight failed for {w.id}: {result.get('reason') or 'not ok'}")
        return reasons

    # -- worker processes ----------------------------------------------------
    def _launch(self, writer: BundleWriter, w: WorkerSpec, attempt: int, feedback: str | None) -> _Run:
        files = self.message_files.get(w.id) or []
        message_file = str(files[attempt - 1]) if len(files) >= attempt else None
        spec = {"job_dir": str(self.job_dir), "worker": w.id, "attempt": attempt,
                "provider": w.provider, "model": w.model, "repo_dir": str(self.snapshot.repo_dir),
                "base_sha": self.snapshot.base_sha, "head_sha": self.snapshot.head_sha,
                "rubric_dir": str(self.rubric_dir), "feedback": feedback, "message_file": message_file,
                "turn_timeout_s": turn_timeout_for(self.budgets.worker_timeout_s)}
        if feedback is not None:
            writer.add_json(f"feedback/{w.id}.attempt{attempt}.json", {"feedback": feedback}, kind="feedback")
        spec_path = self.job_dir / "specs" / f"{w.id}.attempt{attempt}.json"
        spec_path.parent.mkdir(parents=True, exist_ok=True)
        spec_path.write_text(json.dumps(spec, indent=2), encoding="utf-8")
        log_path = self.job_dir / "logs" / f"{w.id}.attempt{attempt}.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        fh = open(log_path, "wb")
        try:
            proc = subprocess.Popen([*self.worker_cmd, str(spec_path)], stdin=subprocess.DEVNULL,
                                    stdout=fh, stderr=subprocess.STDOUT, start_new_session=True,
                                    env=clean_env(self.job_dir / "homes" / w.id, w.provider))
        except BaseException:
            fh.close()
            raise
        return _Run(worker=w, attempt=attempt, proc=proc, started=time.monotonic(), log_fh=fh)

    def _outcome(self, run: _Run, killed: str | None) -> tuple[str, str | None]:
        """(reply, error) for a finished attempt; also adds its stats to the budget."""
        out_path = self.job_dir / "out" / f"{run.worker.id}.attempt{run.attempt}.json"
        out: Any = None
        read_err = None
        if out_path.is_file():
            try:
                out = json.loads(out_path.read_text(encoding="utf-8"))
                if not isinstance(out, dict):
                    raise ValueError("not a JSON object")
            except (OSError, ValueError) as exc:
                out, read_err = None, f"worker output unreadable: {type(exc).__name__}: {exc}"
        if out is not None:
            calls, tokens = _usage(out.get("stats"))
            self.model_calls += calls
            self.tokens += tokens
        if killed is not None:
            return "", killed
        if out is None:
            return "", read_err or f"worker exited {run.proc.returncode} without an output file"
        if out.get("worker") != run.worker.id or out.get("attempt") != run.attempt:
            return "", "worker output names a different worker or attempt"
        reply = out.get("reply") if isinstance(out.get("reply"), str) else ""
        error = out.get("error")
        error = scrub(str(error))[:_ERR_MAX] if error is not None else None
        if not reply and error is None:
            error = "worker wrote no reply"
        return reply, error

    def _record(self, writer: BundleWriter, run: _Run, killed: str | None) -> ReviewCheck:
        run.log_fh.close()
        reply, error = self._outcome(run, killed)
        return self._seal_and_check(writer, run.worker.id, run.attempt, reply, error)

    def _seal_and_check(self, writer: BundleWriter, w: str, n: int, reply: str,
                        error: str | None) -> ReviewCheck:
        text = extract_review_text(reply) if reply else ""
        record_reply(writer, w, n, reply, text, error=error)
        check = check_review(text, self.snapshot, self.rubric)
        review = parse_review(text)[0] if check.schema_valid else None
        writer.add_check(w, n, check, review, self.snapshot)
        self.summaries.append(ReviewSummary(
            worker=w, attempt=n, schema_valid=check.schema_valid,
            mechanically_acceptable=check.mechanically_acceptable, passed=check.passed,
            fabricated=check.fabricated, unsupported=check.unsupported, error=error))
        return check

    def _budget_stop(self, work_left: bool) -> str | None:
        b = self.budgets
        if work_left and time.monotonic() - self.t0 > b.wall_clock_s:
            return "wall_clock_s"
        for name, used, limit in (("max_model_calls", self.model_calls, b.max_model_calls),
                                  ("max_tokens", self.tokens, b.max_tokens)):
            if used > limit or (work_left and used >= limit):
                return name
        return None

    def _run_attempts(self, writer: BundleWriter) -> str | None:
        pending: list[tuple[WorkerSpec, int, str | None]] = [(w, 1, None) for w in self.roster.workers]
        running: list[_Run] = []
        stopped_by = None
        try:
            while pending or running:
                for run in list(running):
                    rc = run.proc.poll()
                    timed_out = rc is None and time.monotonic() - run.started > self.budgets.worker_timeout_s
                    if rc is None and not timed_out:
                        continue
                    if timed_out:
                        _kill(run.proc)
                    running.remove(run)
                    check = self._record(writer, run, "timeout" if timed_out else None)
                    if not check.mechanically_acceptable and run.attempt < self.budgets.max_attempts:
                        pending.append((run.worker, run.attempt + 1, build_feedback(check)))
                stopped_by = self._budget_stop(bool(pending or running))
                if stopped_by is not None:
                    for run in list(running):
                        _kill(run.proc)
                        running.remove(run)
                        self._record(writer, run, "killed")
                    pending.clear()
                    break
                busy: dict[str, int] = {}
                for run in running:
                    busy[run.worker.provider] = busy.get(run.worker.provider, 0) + 1
                for item in list(pending):
                    provider = item[0].provider
                    if busy.get(provider, 0) < self.roster.concurrency_for(provider):
                        pending.remove(item)
                        try:
                            running.append(self._launch(writer, *item))
                        except OSError as exc:  # e.g. worker command missing: a failed attempt, not a crash
                            self._seal_and_check(writer, item[0].id, item[1], "",
                                                 scrub(f"launch failed: {type(exc).__name__}: {exc}")[:_ERR_MAX])
                            continue
                        busy[provider] = busy.get(provider, 0) + 1
                if running:
                    time.sleep(_POLL_S)
        finally:
            for run in running:  # only reached with live processes when an exception escaped
                _kill(run.proc)
                run.log_fh.close()
        return stopped_by


def run_job(job_dir: Path, snapshot: GitSnapshot, roster: Roster, rubric_dir: Path, budgets: Budgets, *,
            allow_echo: bool = False, private_key: bytes | None = None,
            message_files: dict[str, list[Path]] | None = None,
            worker_cmd: list[str] | None = None, target: dict | None = None) -> JobResult:
    """`target` is recorded as job.json's target and must hold no local paths; without it the
    repository's folder name and the snapshot's SHAs are recorded."""
    job_dir = Path(job_dir).resolve()
    rubric_dir = Path(rubric_dir).resolve()
    job_dir.mkdir(parents=True, exist_ok=True)
    cmd = list(worker_cmd) if worker_cmd is not None else [sys.executable, "-m", "hallmarked.worker"]
    job = _Job(job_dir, snapshot, roster, rubric_dir, budgets, private_key, message_files, cmd)

    verdict = check_roster(roster, allow_echo)
    reasons = list(verdict.reasons)
    if any(w.id == ORCHESTRATOR_LOG for w in roster.workers):
        reasons.append(f"worker id {ORCHESTRATOR_LOG!r} is reserved")
    meta = {
        "id": job_dir.name,
        "checks_version": CHECKS_VERSION,
        "rubric": job.rubric.model_dump(),
        "rubric_hash": rubric_hash(rubric_dir),
        "target": dict(target) if target is not None else {
            "repo": Path(snapshot.repo_dir).name, "base": snapshot.base_sha, "head": snapshot.head_sha},
        "roster": roster.model_dump(),
        "budgets": asdict(budgets),
        "openminion_version": openminion_version(),
        "offline": verdict.offline,
        "reduced": verdict.reduced,
    }
    writer = BundleWriter(job_dir / "bundle", meta)
    if reasons:
        return job._finish(writer, "blocked", reasons)

    try:  # read (and cache) everything the bundle and the checks need from git before any paid call
        snapshot.tree()
        snapshot.identifiers()
        snapshot.changed()
        _ = snapshot.diff
    except (GitError, OSError) as exc:
        return job._finish(writer, "blocked", [scrub(f"snapshot failed: {exc}")[:_ERR_MAX]])

    reasons = job._preflight_all(writer)
    if reasons:
        return job._finish(writer, "blocked", reasons)

    writer.add_snapshot(snapshot)
    stopped_by = job._run_attempts(writer)
    if stopped_by is not None:
        return job._finish(writer, "budget_exceeded", [f"budget {stopped_by} exhausted"], stopped_by)
    status = "accepted" if any(s.mechanically_acceptable for s in job.summaries) else "rejected"
    return job._finish(writer, status, [])
