"""Job runner: a fixed sequence of plain-Python steps; no model decides control flow.

Order: roster rules -> snapshot data read from git (a git failure blocks the job before any paid
call) -> prepare and preflight every worker home -> snapshot written -> attempt 1 for all
workers (concurrent within per-provider limits) -> record each finished attempt on this thread
(reply, sealed review, check) -> attempt 2 for workers whose review is not mechanically
acceptable, with feedback from their own failed checks only -> judging of every final attempt's
mechanically upheld/misplaced findings (two judges, a second opinion on splits, then the human
gate) -> merged final review -> status -> close and sign. Judge and second-opinion calls are the
same worker process in role "judge" and share the reviewers' budgets.

Working state lives in the job dir (homes/, specs/, out/, logs/, findings/); the evidence bundle
is written to <job_dir>/bundle, which must not exist yet.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable

from hallmarked.bundle import BundleWriter
from hallmarked.checks import CHECKS_VERSION, check_review
from hallmarked.findings import FindingsLog, openminion_version, scrub
from hallmarked.judging import (JUDGING_VERSION, REASON_NO_PAIR, REASON_NO_SECOND, VERDICT_KEY,
                                assign_judges, chunk_findings, decide, judge_message,
                                needs_second_opinion, parse_verdict, pick_second_opinion)
from hallmarked.merge import (UPHELD, MergedInput, job_status, merge_findings, render_final_review,
                              review_accepted)
from hallmarked.models import Finding, FindingStatus, Review, ReviewCheck, parse_review
from hallmarked.reply import extract_json_text, extract_review_text, record_judge_reply, record_reply
from hallmarked.roster import Roster, WorkerSpec, check_roster, preflight
from hallmarked.rubric import load_rubric, rubric_hash
from hallmarked.snapshot import GitError, GitSnapshot
from hallmarked.worker import clean_env, home_for, prepare_home

ORCHESTRATOR_LOG = "orchestrator"
JUDGE_SKILL_SUBDIR = "judge"
HUMAN_DECISIONS = {"uphold": "upheld_by_human", "reject": "rejected_by_human"}
_JUDGED_STATUSES = (FindingStatus.upheld, FindingStatus.misplaced)
PREPARE_THREADS = 4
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
    status: str  # accepted | rejected | disputed | blocked | budget_exceeded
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
    name: str  # output, spec and log file stem


@dataclass(frozen=True)
class ReviewRecord:
    """One recorded (sealed and checked) review: the input of the judging phase."""
    worker: str
    model: str
    attempt: int
    review: Review | None
    check: ReviewCheck


@dataclass
class JudgedFinding:
    writer: str
    writer_model: str
    attempt: int
    index: int
    severity: str
    mechanical_status: str
    finding: Finding
    judges: list[str]
    votes: list[str | None]
    second_judge: str | None = None
    second_vote: str | None = None
    outcome: str = "disputed"
    reason: str = ""
    decision: str | None = None

    def to_json(self) -> dict:
        return {"writer": self.writer, "writer_model": self.writer_model, "attempt": self.attempt,
                "index": self.index, "severity": self.severity,
                "mechanical_status": self.mechanical_status, "judges": list(self.judges),
                "votes": list(self.votes),
                "second_opinion": None if self.second_judge is None else {
                    "judge": self.second_judge, "vote": self.second_vote},
                "outcome": self.outcome, "reason": self.reason, "decision": self.decision}


@dataclass(frozen=True)
class _JudgeCall:
    judge: WorkerSpec
    name: str  # replies/<name>.json, verdicts/<name>.json, out/<name>.json
    writer: str
    attempt: int
    indexes: list[int]
    message: str
    second: bool


@dataclass
class JudgingResult:
    findings: list[JudgedFinding]
    calls: list[dict]
    stopped_by: str | None = None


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
                 worker_cmd: list[str], *, offline: bool = False):
        """message_files: offline (echo) test hook, keyed by reviewer id (one file per attempt) or by
        a judge call's output name (first file used). offline: the roster verdict was offline, so
        echo judges may share a provider (assign_judges allow_same_provider)."""
        self.job_dir, self.snapshot, self.roster = job_dir, snapshot, roster
        self.rubric_dir, self.budgets, self.private_key = rubric_dir, budgets, private_key
        self.judge_skill_dir = rubric_dir / JUDGE_SKILL_SUBDIR
        self.message_files = message_files or {}
        self.worker_cmd = worker_cmd
        self.offline = offline
        self.rubric = load_rubric(rubric_dir)
        self.log = FindingsLog(job_dir / "findings" / f"{ORCHESTRATOR_LOG}.jsonl")
        self.summaries: list[ReviewSummary] = []
        self.records: dict[str, ReviewRecord] = {}  # worker id -> latest recorded attempt
        self.model_calls = 0
        self.tokens = 0
        self.t0 = time.monotonic()

    # -- bundle helpers ------------------------------------------------------
    def _finish(self, writer: BundleWriter, status: str, reasons: list[str],
                stopped_by: str | None = None, extra: dict | None = None) -> JobResult:
        for w in [*self.roster.workers, *self.roster.judges]:
            path = self.job_dir / "findings" / f"{w.id}.jsonl"
            if path.is_file():
                writer.add_json(f"findings/{w.id}.json", {"lines": _read_jsonl(path)}, kind="findings")
        writer.add_json(f"findings/{ORCHESTRATOR_LOG}.json",
                        {"lines": _read_jsonl(self.log.path)}, kind="findings")
        writer.add_json("result.json", {
            "status": status, "reasons": reasons,
            "budget": {"model_calls": self.model_calls, "tokens": self.tokens,
                       "elapsed_s": round(time.monotonic() - self.t0, 3), "stopped_by": stopped_by},
            "reviews": [asdict(s) for s in self.summaries],
            "models": {w.id: w.model for w in [*self.roster.workers, *self.roster.judges]},
            **(extra or {})}, kind="result")
        root_hash = writer.close(self.private_key)
        return JobResult(status=status, bundle_root=writer.root, root_hash=root_hash,
                         reviews=list(self.summaries))

    def _preflight_all(self, writer: BundleWriter) -> list[str]:
        """prepare_home + preflight for every reviewer home and every judge home (homes/<id>.judge),
        at most PREPARE_THREADS at once and within each provider's concurrency limit; results are
        recorded in roster order (reviewers, then judges) so the bundle does not depend on timing."""
        max_steps = max_steps_for(self.budgets, len(self.roster.workers))
        homes = [(w, self.job_dir / "homes" / w.id, self.rubric_dir) for w in self.roster.workers]
        homes += [(j, self.judge_home(j), self.judge_skill_dir) for j in self.roster.judges]
        limits = {p: threading.Semaphore(self.roster.concurrency_for(p)) for p in {w.provider for w, _, _ in homes}}

        def one(w: WorkerSpec, home: Path, skill_dir: Path) -> dict:
            with limits[w.provider]:
                try:
                    with self.log.call("setup", "prepare_home", w.provider, w.model):
                        prepare_home(home, w.provider, w.model, skill_dir, log=self.log, max_steps=max_steps)
                except Exception as exc:  # noqa: BLE001 - becomes a blocked reason, never a crash
                    return {"ok": False, "summary": {}, "failed_checks": [],
                            "reason": scrub(f"prepare_home failed: {type(exc).__name__}: {exc}")[:_ERR_MAX]}
                with self.log.call("preflight", "doctor --check-turn", w.provider, w.model) as rec:
                    result = preflight(home, timeout_s=self.budgets.preflight_timeout_s, provider=w.provider)
                    rec["message"] = result.get("reason")
                return result

        with ThreadPoolExecutor(max_workers=max(1, min(PREPARE_THREADS, len(homes)))) as pool:
            futures = [pool.submit(one, *item) for item in homes]
            results = [f.result() for f in futures]
        reasons = []
        for (w, _, _), result in zip(homes, results):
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
        return self._spawn(w, attempt, f"{w.id}.attempt{attempt}", spec)

    def _launch_judge(self, call: _JudgeCall) -> _Run:
        j = call.judge
        files = self.message_files.get(call.name) or []
        spec = {"job_dir": str(self.job_dir), "worker": j.id, "attempt": 1, "provider": j.provider,
                "model": j.model, "rubric_dir": str(self.rubric_dir), "skill_dir": str(self.judge_skill_dir),
                "role": "judge", "message": call.message, "out_name": call.name, "feedback": None,
                "message_file": str(files[0]) if files else None,
                "home": str(self.judge_home(j)),
                "turn_timeout_s": turn_timeout_for(self.budgets.worker_timeout_s)}
        return self._spawn(j, 1, call.name, spec)

    def judge_home(self, w: WorkerSpec) -> Path:
        """Every judge-role call (judge or second opinion, even by a reviewer) runs in
        homes/<id>.judge; ids cannot contain a dot, so this is never a reviewer's home."""
        return self.job_dir / "homes" / f"{w.id}.judge"

    def _spawn(self, w: WorkerSpec, attempt: int, name: str, spec: dict) -> _Run:
        spec_path = self.job_dir / "specs" / f"{name}.json"
        spec_path.parent.mkdir(parents=True, exist_ok=True)
        spec_path.write_text(json.dumps(spec, indent=2), encoding="utf-8")
        log_path = self.job_dir / "logs" / f"{name}.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        fh = open(log_path, "wb")
        try:
            proc = subprocess.Popen([*self.worker_cmd, str(spec_path)], stdin=subprocess.DEVNULL,
                                    stdout=fh, stderr=subprocess.STDOUT, start_new_session=True,
                                    env=clean_env(home_for(spec), w.provider))
        except BaseException:
            fh.close()
            raise
        return _Run(worker=w, attempt=attempt, proc=proc, started=time.monotonic(), log_fh=fh, name=name)

    def _outcome(self, run: _Run, killed: str | None) -> tuple[str, str | None]:
        """(reply, error) for a finished attempt; also adds its stats to the budget."""
        out_path = self.job_dir / "out" / f"{run.name}.json"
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
        model = next((x.model for x in self.roster.workers if x.id == w), "")
        if w not in self.records or n >= self.records[w].attempt:
            self.records[w] = ReviewRecord(worker=w, model=model, attempt=n, review=review, check=check)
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

    # -- judging ---------------------------------------------------------------
    def _seal_verdict(self, writer: BundleWriter, call: _JudgeCall, reply: str,
                      error: str | None) -> tuple[dict[int, str | None], dict]:
        """Record the raw reply and seal the extracted verdict, then (only then) parse it.
        A failed call or a verdict missing, duplicating or garbling an index gives None for that
        finding: a failed judge never counts as a pass."""
        text = extract_json_text(reply, VERDICT_KEY) if reply else ""
        record_judge_reply(writer, call.name, reply, text, error=error)
        parsed, parse_error = parse_verdict(text, call.indexes, len(self.rubric.judge_questions))
        votes = {i: (parsed[i].overall if i in parsed else None) for i in call.indexes}
        info = {"name": call.name, "judge": call.judge.id, "writer": call.writer, "attempt": call.attempt,
                "indexes": list(call.indexes), "second_opinion": call.second, "error": error,
                "parse_error": parse_error}
        return votes, info

    def _run_judge_calls(self, writer: BundleWriter, calls: list[_JudgeCall],
                         results: dict[str, dict[int, str | None]], infos: list[dict]) -> str | None:
        pending = list(calls)
        running: list[tuple[_Run, _JudgeCall]] = []
        stopped_by = None

        def record(run: _Run, call: _JudgeCall, killed: str | None) -> None:
            run.log_fh.close()
            reply, error = self._outcome(run, killed)
            results[call.name], info = self._seal_verdict(writer, call, reply, error)
            infos.append(info)

        try:
            while pending or running:
                for item in list(running):
                    run, call = item
                    rc = run.proc.poll()
                    timed_out = rc is None and time.monotonic() - run.started > self.budgets.worker_timeout_s
                    if rc is None and not timed_out:
                        continue
                    if timed_out:
                        _kill(run.proc)
                    running.remove(item)
                    record(run, call, "timeout" if timed_out else None)
                stopped_by = self._budget_stop(bool(pending or running))
                if stopped_by is not None:
                    for item in list(running):
                        _kill(item[0].proc)
                        running.remove(item)
                        record(*item, "killed")
                    pending.clear()
                    break
                busy: dict[str, int] = {}
                for run, _ in running:
                    busy[run.worker.provider] = busy.get(run.worker.provider, 0) + 1
                for call in list(pending):
                    provider = call.judge.provider
                    if busy.get(provider, 0) < self.roster.concurrency_for(provider):
                        pending.remove(call)
                        try:
                            running.append((self._launch_judge(call), call))
                        except OSError as exc:
                            results[call.name], info = self._seal_verdict(
                                writer, call, "", scrub(f"launch failed: {type(exc).__name__}: {exc}")[:_ERR_MAX])
                            infos.append(info)
                            continue
                        busy[provider] = busy.get(provider, 0) + 1
                if running:
                    time.sleep(_POLL_S)
        finally:
            for run, _ in running:  # only reached with live processes when an exception escaped
                _kill(run.proc)
                run.log_fh.close()
        return stopped_by

    def _calls_for(self, judge: WorkerSpec, rec: ReviewRecord, items: list[tuple[int, Finding]],
                   second: bool) -> list[_JudgeCall]:
        questions = self.rubric.judge_questions
        tag = ".second" if second else ""
        return [_JudgeCall(judge=judge, name=f"{judge.id}.{rec.worker}.attempt{rec.attempt}{tag}.chunk{k}",
                           writer=rec.worker, attempt=rec.attempt, indexes=[i for i, _ in chunk],
                           message=judge_message(chunk, questions), second=second)
                for k, chunk in enumerate(chunk_findings(items, questions))]

    def judge(self, writer: BundleWriter, reviews: list[ReviewRecord],
              decide_fn: Callable[[dict], str | None] | None = None) -> JudgingResult:
        """Judge every upheld/misplaced finding of `reviews` (already sealed and checked in
        `writer`), apply the human gate and write judging.json. On a budget stop nothing after
        the stopped round is written and JudgingResult.stopped_by is set."""
        judges = list(self.roster.judges)
        pool = judges + list(self.roster.workers)
        judged: list[JudgedFinding] = []
        pairs: dict[tuple[str, int], tuple[WorkerSpec, WorkerSpec] | None] = {}
        first_calls: list[_JudgeCall] = []
        for rec in reviews:
            if rec.review is None or not rec.check.schema_valid:
                continue
            items = [(fc.index, rec.review.findings[fc.index]) for fc in rec.check.findings
                     if fc.status in _JUDGED_STATUSES]
            if not items:
                continue
            pair = assign_judges(rec.model, judges, allow_same_provider=self.offline)
            pairs[(rec.worker, rec.attempt)] = pair
            status = {fc.index: fc.status.value for fc in rec.check.findings}
            for i, f in items:
                judged.append(JudgedFinding(
                    writer=rec.worker, writer_model=rec.model, attempt=rec.attempt, index=i,
                    severity=f.severity.value, mechanical_status=status[i], finding=f,
                    judges=[j.id for j in pair] if pair else [], votes=[]))
            if pair is not None:
                for j in pair:
                    first_calls += self._calls_for(j, rec, items, second=False)

        results: dict[str, dict[int, str | None]] = {}
        infos: list[dict] = []
        stopped = self._run_judge_calls(writer, first_calls, results, infos)
        if stopped is not None:
            return JudgingResult(findings=judged, calls=infos, stopped_by=stopped)

        second_calls: list[_JudgeCall] = []

        def vote(judge_id: str, jf: JudgedFinding, second: bool) -> str | None:
            for call in (*first_calls, *second_calls):
                if ((call.judge.id, call.writer, call.attempt, call.second) == (judge_id, jf.writer, jf.attempt, second)
                        and jf.index in call.indexes):
                    return results.get(call.name, {}).get(jf.index)
            return None


        recs = {(r.worker, r.attempt): r for r in reviews}
        second_items: dict[tuple[str, int], list[tuple[int, Finding]]] = {}
        seconds: dict[tuple[str, int], WorkerSpec] = {}
        for jf in judged:
            key = (jf.writer, jf.attempt)
            pair = pairs[key]
            if pair is None:
                jf.outcome, jf.reason = "disputed", REASON_NO_PAIR
                continue
            jf.votes = [vote(j.id, jf, False) for j in pair]
            if not needs_second_opinion(jf.severity, *jf.votes):
                continue
            second = pick_second_opinion(jf.writer_model, pair, pool)
            if second is None:
                jf.outcome, jf.reason = "disputed", REASON_NO_SECOND
                continue
            jf.second_judge = second.id
            seconds[key] = second
            second_items.setdefault(key, []).append((jf.index, jf.finding))
        for key, items in second_items.items():
            second_calls += self._calls_for(seconds[key], recs[key], items, second=True)
        stopped = self._run_judge_calls(writer, second_calls, results, infos)
        if stopped is not None:
            return JudgingResult(findings=judged, calls=infos, stopped_by=stopped)

        for jf in judged:
            if jf.reason:  # no pair / no second opinion: already disputed
                continue
            if jf.second_judge is not None:
                jf.second_vote = vote(jf.second_judge, jf, True)
            jf.outcome, jf.reason = decide(jf.severity, jf.votes[0], jf.votes[1], jf.second_vote)

        for jf in judged:
            if jf.outcome != "disputed" or decide_fn is None:
                continue
            try:
                answer = decide_fn({"writer": jf.writer, "attempt": jf.attempt, "index": jf.index,
                                    "finding": jf.finding.model_dump(mode="json"), "judges": list(jf.judges),
                                    "votes": list(jf.votes), "second_opinion": jf.to_json()["second_opinion"],
                                    "reason": jf.reason})
            except Exception as exc:  # noqa: BLE001 - a failed prompt leaves the finding disputed
                with self.log.call("judging", "human gate", "human", "human") as rec:
                    rec["message"] = scrub(f"decide_fn failed: {type(exc).__name__}: {exc}")[:_ERR_MAX]
                answer = None
            if answer not in HUMAN_DECISIONS:
                continue
            writer.add_json(f"decisions/{jf.writer}.attempt{jf.attempt}.f{jf.index}.json",
                            {"decision": answer, "by": "human", "finding": jf.finding.model_dump(mode="json")},
                            kind="human_decision")
            jf.decision, jf.outcome = answer, HUMAN_DECISIONS[answer]

        infos.sort(key=lambda c: c["name"])
        writer.add_json("judging.json", {"judging_version": JUDGING_VERSION,
                                         "allow_same_provider": self.offline,
                                         "calls": infos, "findings": [jf.to_json() for jf in judged]},
                        kind="judging")
        return JudgingResult(findings=judged, calls=infos)

    def final_review(self, writer: BundleWriter, reviews: list[ReviewRecord],
                     judged: list[JudgedFinding], job_id: str) -> tuple[list[str], bool]:
        """Write final_review.json/.md; returns (accepted review names, any review accepted)."""
        outcome = {(jf.writer, jf.attempt, jf.index): jf.outcome for jf in judged}
        items: list[MergedInput] = []
        for rec in reviews:  # roster order
            if rec.review is None:
                continue
            for fc in rec.check.findings:
                o = outcome.get((rec.worker, rec.attempt, fc.index))
                if o is None:
                    continue
                f = rec.review.findings[fc.index]
                rng = ((fc.corrected_line_start, fc.corrected_line_end)
                       if fc.corrected_line_start is not None and fc.corrected_line_end is not None
                       else (f.line_start, f.line_end))
                items.append(MergedInput(rec.worker, rec.attempt, fc.index, f, rng, o))
        accepted: list[str] = []
        for rec in reviews:
            if rec.review is None or not rec.check.schema_valid:
                continue
            own = [outcome.get((rec.worker, rec.attempt, i)) for i in range(len(rec.review.findings))]
            others = any(o in UPHELD for (w, _, _), o in outcome.items() if w != rec.worker)
            if review_accepted(rec.review, own, others, fabricated=rec.check.fabricated):
                accepted.append(f"{rec.worker}.attempt{rec.attempt}")
        data, text = render_final_review(merge_findings(items), {
            "id": job_id, "base_sha": self.snapshot.base_sha, "head_sha": self.snapshot.head_sha,
            "rubric": self.rubric.name})
        writer.add_json("final_review.json", data, kind="final_review")
        writer.add_text("final_review.md", text, kind="final_review")
        return accepted, bool(accepted)


def run_judging(job: _Job, writer: BundleWriter, reviews: list[ReviewRecord],
                decide_fn: Callable[[dict], str | None] | None = None) -> JudgingResult:
    """The judging phase on reviews already sealed and checked in `writer` (also used without
    reviewer workers, e.g. by the judge canary). Judge homes must be prepared (run_job does it in
    preflight; a worker process prepares a missing home itself)."""
    return job.judge(writer, reviews, decide_fn)


def run_job(job_dir: Path, snapshot: GitSnapshot, roster: Roster, rubric_dir: Path, budgets: Budgets, *,
            allow_echo: bool = False, private_key: bytes | None = None,
            message_files: dict[str, list[Path]] | None = None,
            worker_cmd: list[str] | None = None, target: dict | None = None,
            decide_fn: Callable[[dict], str | None] | None = None) -> JobResult:
    """`target` is recorded as job.json's target and must hold no local paths; without it the
    repository's folder name and the snapshot's SHAs are recorded. `decide_fn` is the human gate:
    called once per disputed finding, "uphold"/"reject" settles it, anything else leaves it disputed."""
    job_dir = Path(job_dir).resolve()
    rubric_dir = Path(rubric_dir).resolve()
    job_dir.mkdir(parents=True, exist_ok=True)
    cmd = list(worker_cmd) if worker_cmd is not None else [sys.executable, "-m", "hallmarked.worker"]
    verdict = check_roster(roster, allow_echo)
    job = _Job(job_dir, snapshot, roster, rubric_dir, budgets, private_key, message_files, cmd,
               offline=verdict.offline)

    reasons = list(verdict.reasons)
    if any(w.id == ORCHESTRATOR_LOG for w in roster.workers):
        reasons.append(f"worker id {ORCHESTRATOR_LOG!r} is reserved")
    if any(j.id == ORCHESTRATOR_LOG for j in roster.judges):
        reasons.append(f"judge id {ORCHESTRATOR_LOG!r} is reserved")
    if not roster.judges:
        reasons.append("roster has no judges")
    if not (job.judge_skill_dir / "SKILL.md").is_file():
        reasons.append(f"rubric has no judge skill ({JUDGE_SKILL_SUBDIR}/SKILL.md)")
    meta = {
        "id": job_dir.name,
        "checks_version": CHECKS_VERSION,
        "judging_version": JUDGING_VERSION,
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
    reviews = [job.records[w.id] for w in roster.workers if w.id in job.records]
    judging = run_judging(job, writer, reviews, decide_fn)
    if judging.stopped_by is not None:
        return job._finish(writer, "budget_exceeded", [f"budget {judging.stopped_by} exhausted during judging"],
                           judging.stopped_by)
    accepted, any_accepted = job.final_review(writer, reviews, judging.findings, meta["id"])
    disputed = [jf for jf in judging.findings if jf.outcome == "disputed"]
    status = job_status(blocked=False, budget_exceeded=False, any_disputed=bool(disputed),
                        any_review_accepted=any_accepted, final_review_written=True)
    reasons = [f"{len(disputed)} finding(s) disputed"] if disputed else []
    return job._finish(writer, status, reasons, extra={
        "outcomes": [{"writer": jf.writer, "attempt": jf.attempt, "index": jf.index, "outcome": jf.outcome}
                     for jf in judging.findings],
        "accepted_reviews": accepted})
