"""verify's `judging` stage: re-derived replies, votes, outcomes, final review and status.

Judged bundles are written by the real orchestrator (run_job); only the worker process is
replaced by a stub that writes the echo worker's output file, so no OpenMinion process starts.
Tampered bundles are re-sealed (ledger chain, manifest and signature rebuilt) so that every
earlier stage passes and the failure is at `judging`.
"""
import json
import os
import subprocess
import time
from pathlib import Path

import pytest

from conftest import BASE, HEAD, RUBRIC_DIR, build_bundle, finding
from hallmarked.canon import canonical_json, sha256_file, sha256_hex
from hallmarked.ledger import _record_hash, read_ledger
from hallmarked.orchestrator import Budgets, _Run, run_job
from hallmarked.roster import Roster, WorkerSpec
from hallmarked.signing import generate_keypair, public_from_private, sign
from hallmarked.snapshot import GitSnapshot
from hallmarked.verify import verify_bundle

import base64

N_QUESTIONS = 3
A = dict(claim="total is computed without validation", quote="value = compute_total()",
         line_start=2, line_end=2, symbols=["compute_total"])
A2 = dict(claim="compute_total result is never checked", quote="value = compute_total()",
          line_start=2, line_end=3, symbols=[])
B = dict(claim="returns a value that may be stale", quote="return value", line_start=3, line_end=3,
         symbols=[], severity="minor")


def review_json(*findings):
    return json.dumps({"summary": "s", "no_issues_found": False,
                       "findings": [finding(**f).model_dump(mode="json") for f in findings]})


def verdict_json(votes: dict[int, str]) -> str:
    result = {"uphold": "pass", "reject": "fail", "unsure": "unsure"}
    return json.dumps({"verdicts": [
        {"finding_index": i, "overall": v,
         "criteria": [{"result": result[v], "reason": "r"}] * N_QUESTIONS}
        for i, v in votes.items()]})


def _fake_spawn(self, w, attempt, name, spec):
    """Stands in for the worker process: writes what the echo worker writes for its message file."""
    mf = spec.get("message_file")
    reply = "openminion: " + Path(mf).read_text(encoding="utf-8") if mf else ""
    out = self.job_dir / "out" / f"{name}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"worker": w.id, "attempt": attempt, "reply": reply,
                               "error": None if mf else "no message file",
                               "stats": {"llm_calls": 1, "input_tokens": 1, "output_tokens": 1}}))
    return _Run(worker=w, attempt=attempt, proc=subprocess.Popen(["true"]), started=time.monotonic(),
                log_fh=open(os.devnull, "wb"), name=name)


@pytest.fixture
def judged(tmp_path, make_repo, monkeypatch):
    """A judged, signed bundle: agreement, a second opinion that settles, a failed second opinion
    settled by the human gate, and two workers credited for one merged finding."""
    monkeypatch.setattr("hallmarked.orchestrator._Job._spawn", _fake_spawn)
    monkeypatch.setattr("hallmarked.orchestrator.prepare_home", lambda *a, **k: None)
    monkeypatch.setattr("hallmarked.orchestrator.preflight",
                        lambda home, **k: {"ok": True, "summary": {}, "failed_checks": []})
    repo, base, head = make_repo(BASE, HEAD)
    snap = GitSnapshot(repo, base, head)
    priv, pub = generate_keypair()
    msgs = tmp_path / "msgs"
    msgs.mkdir()

    def put(name, text):
        p = msgs / name
        p.write_text(text, encoding="utf-8")
        return [p]

    files = {
        "w1": put("w1", review_json(A, B)),
        "w2": put("w2", review_json(A2)),
        "j1.w1.attempt1.chunk0": put("j1w1", verdict_json({0: "uphold", 1: "uphold"})),
        "j2.w1.attempt1.chunk0": put("j2w1", verdict_json({0: "uphold", 1: "reject"})),
        "j3.w1.attempt1.second.chunk0": put("j3w1", verdict_json({1: "reject"})),
        "j1.w2.attempt1.chunk0": put("j1w2", verdict_json({0: "uphold"})),
        "j2.w2.attempt1.chunk0": put("j2w2", verdict_json({0: "reject"})),
        "j3.w2.attempt1.second.chunk0": put("j3w2", "this is not a verdict"),
    }
    ros = Roster(workers=[WorkerSpec(id=w, provider="echo", model=f"echo-{w}") for w in ("w1", "w2")],
                 judges=[WorkerSpec(id=j, provider="echo", model=f"echo-{j}") for j in ("j1", "j2", "j3")])
    res = run_job(tmp_path / "job", snap, ros, RUBRIC_DIR, Budgets(), allow_echo=True, private_key=priv,
                  message_files=files, decide_fn=lambda item: "uphold")
    return res.bundle_root, pub, priv


def read(root: Path, rel: str):
    return json.loads((root / rel).read_text(encoding="utf-8"))


def reseal(root: Path, priv: bytes, changes: dict[str, bytes | None]) -> None:
    """Apply file changes (None deletes, new paths are appended to the ledger), then rebuild the
    ledger hash chain, the manifest and its signature, as a dishonest writer with the key would."""
    records = read_ledger(root / "ledger.jsonl")
    for rel, data in changes.items():
        p = root / rel
        if data is None:
            p.unlink()
            records = [r for r in records if r.get("path") != rel]
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        recs = [r for r in records if r.get("path") == rel]
        if recs:
            recs[0]["sha256"] = sha256_hex(data)
        else:
            records.append({"ts": "t", "kind": "record_added", "path": rel, "sha256": sha256_hex(data),
                            "data": {"kind": "x"}})
    prev = "0" * 64
    for i, r in enumerate(records):
        r["seq"], r["prev"] = i, prev
        r.pop("hash", None)
        r["hash"] = prev = _record_hash(r)
    (root / "ledger.jsonl").write_bytes(b"".join(canonical_json(r) + b"\n" for r in records))
    (root / "manifest.json").unlink()
    files = {p.relative_to(root).as_posix(): sha256_file(p) for p in sorted(root.rglob("*")) if p.is_file()}
    root_hash = sha256_hex(canonical_json({"files": files, "ledger_head": prev}))
    manifest = {"files": files, "ledger_head": prev, "root_hash": root_hash,
                "signature": base64.b64encode(sign(priv, root_hash.encode())).decode(),
                "public_key": base64.b64encode(public_from_private(priv)).decode()}
    (root / "manifest.json").write_bytes(canonical_json(manifest))


def judging_failures(rep):
    assert not rep.ok
    assert {f.stage for f in rep.failures} == {"judging"}, rep.failures
    return [(f.record, f.detail) for f in rep.failures]


def records(rep):
    return [f.record for f in rep.failures]


def set_verdict(root, priv, name, votes):
    """Change a sealed verdict and its raw reply together, so only the votes differ."""
    text = verdict_json(votes)
    reply = read(root, f"replies/{name}.json")
    reply["raw"] = "openminion: " + text
    reseal(root, priv, {f"verdicts/{name}.json": text.encode(), f"replies/{name}.json": canonical_json(reply)})


# -- honest bundles ----------------------------------------------------------------------------

def test_judged_bundle_verifies(judged):
    root, pub, _ = judged
    rep = verify_bundle(root, pub)
    assert rep.ok, rep.failures
    judging = read(root, "judging.json")
    outcomes = {(f["writer"], f["index"]): (f["outcome"], f["reason"]) for f in judging["findings"]}
    assert outcomes == {("w1", 0): ("upheld_by_judges", "judges agree"),
                        ("w1", 1): ("rejected_by_judges", "second opinion settles"),
                        ("w2", 0): ("upheld_by_human", "second opinion failed")}
    assert read(root, "decisions/w2.attempt1.f0.json")["decision"] == "uphold"
    assert read(root, "result.json")["status"] == "accepted"
    assert read(root, "final_review.json")["findings"][0]["found_by"] == ["w1", "w2"]


def test_plan2_bundle_without_judging_version_verifies_as_before(tmp_path, snap, rubric):
    root, pub, _ = build_bundle(tmp_path / "b", snap, rubric)
    assert "judging_version" not in read(root, "job.json")
    rep = verify_bundle(root, pub)
    assert rep.ok and rep.failures == [] and rep.rechecked == 1


def test_budget_stopped_judging_without_judging_records_verifies(judged):
    root, pub, priv = judged
    result = read(root, "result.json")
    for key in ("outcomes", "accepted_reviews"):
        del result[key]
    result["status"], result["reasons"] = "budget_exceeded", ["budget max_model_calls exhausted during judging"]
    result["budget"]["stopped_by"] = "max_model_calls"
    reseal(root, priv, {"result.json": canonical_json(result), "judging.json": None,
                        "final_review.json": None, "final_review.md": None,
                        "decisions/w2.attempt1.f0.json": None})
    assert verify_bundle(root, pub).ok


# -- tampered but otherwise consistent bundles -------------------------------------------------

def test_changed_vote_fails_at_judging(judged):
    root, pub, priv = judged
    set_verdict(root, priv, "j1.w1.attempt1.chunk0", {0: "reject", 1: "uphold"})
    fails = judging_failures(verify_bundle(root, pub))
    assert any(r == "judging.json" and "w1.attempt1 finding 0" in d for r, d in fails), fails


def test_vote_change_that_needs_no_new_call_fails_at_judging(judged):
    # j2 now upholds w1's finding 1: the judges agree, so the recorded second opinion is unexpected
    root, pub, priv = judged
    set_verdict(root, priv, "j2.w1.attempt1.chunk0", {0: "uphold", 1: "uphold"})
    fails = judging_failures(verify_bundle(root, pub))
    recs = [r for r, _ in fails]
    assert "judging.json" in recs and "final_review.json" in recs
    assert "verdicts/j3.w1.attempt1.second.chunk0.json" in recs


def test_edited_decision_fails_at_judging(judged):
    root, pub, priv = judged
    d = read(root, "decisions/w2.attempt1.f0.json")
    d["decision"] = "reject"
    reseal(root, priv, {"decisions/w2.attempt1.f0.json": canonical_json(d)})
    fails = judging_failures(verify_bundle(root, pub))
    assert any(r == "judging.json" and "w2.attempt1 finding 0" in d for r, d in fails), fails


def test_decision_for_a_settled_finding_fails_at_judging(judged):
    root, pub, priv = judged
    d = read(root, "decisions/w2.attempt1.f0.json")
    d["decision"], d["finding"] = "reject", read(root, "reviews/w1.attempt1.json")["findings"][0]
    reseal(root, priv, {"decisions/w1.attempt1.f0.json": canonical_json(d)})
    fails = judging_failures(verify_bundle(root, pub))
    assert any(r == "decisions/w1.attempt1.f0.json" and "not disputed" in d for r, d in fails), fails


def test_edited_final_review_json_fails_at_judging(judged):
    root, pub, priv = judged
    final = read(root, "final_review.json")
    final["findings"][0]["found_by"] = ["w1"]
    reseal(root, priv, {"final_review.json": canonical_json(final)})
    assert records(verify_bundle(root, pub)) == ["final_review.json"]


def test_edited_final_review_md_fails_at_judging(judged):
    root, pub, priv = judged
    text = (root / "final_review.md").read_text(encoding="utf-8").replace("found by: w1, w2", "found by: w1")
    reseal(root, priv, {"final_review.md": text.encode()})
    assert records(verify_bundle(root, pub)) == ["final_review.md"]


def test_edited_judging_outcome_fails_at_judging(judged):
    root, pub, priv = judged
    j = read(root, "judging.json")
    j["findings"][1]["outcome"] = "upheld_by_judges"
    reseal(root, priv, {"judging.json": canonical_json(j)})
    fails = judging_failures(verify_bundle(root, pub))
    assert fails == [("judging.json", fails[0][1])] and "outcome" in fails[0][1]


def test_recorded_call_error_is_not_used_for_votes(judged):
    # an error text on a call that returned a valid verdict changes nothing re-derived
    root, pub, priv = judged
    j = read(root, "judging.json")
    j["calls"][0]["error"] = "timeout"
    reseal(root, priv, {"judging.json": canonical_json(j)})
    assert verify_bundle(root, pub).ok


def test_edited_result_status_fails_at_judging(judged):
    root, pub, priv = judged
    result = read(root, "result.json")
    result["status"] = "rejected"
    reseal(root, priv, {"result.json": canonical_json(result)})
    fails = judging_failures(verify_bundle(root, pub))
    assert [r for r, _ in fails] == ["result.json"] and "status" in fails[0][1]


def test_edited_result_outcomes_fail_at_judging(judged):
    root, pub, priv = judged
    result = read(root, "result.json")
    result["accepted_reviews"] = ["w1.attempt1"]
    reseal(root, priv, {"result.json": canonical_json(result)})
    assert records(verify_bundle(root, pub)) == ["result.json"]


def test_reply_whose_extraction_differs_from_sealed_review_fails(judged):
    root, pub, priv = judged
    reply = read(root, "replies/w1.attempt1.json")
    reply["raw"] = "openminion: " + review_json(A)
    reseal(root, priv, {"replies/w1.attempt1.json": canonical_json(reply)})
    fails = judging_failures(verify_bundle(root, pub))
    assert [r for r, _ in fails] == ["replies/w1.attempt1.json"]


def test_judge_reply_whose_extraction_differs_from_sealed_verdict_fails(judged):
    root, pub, priv = judged
    name = "j1.w2.attempt1.chunk0"
    reply = read(root, f"replies/{name}.json")
    reply["raw"] = "openminion: " + verdict_json({0: "reject"})
    reseal(root, priv, {f"replies/{name}.json": canonical_json(reply)})
    assert records(verify_bundle(root, pub)) == [f"replies/{name}.json"]


def test_sealed_verdict_without_reply_fails(judged):
    root, pub, priv = judged
    reseal(root, priv, {"replies/j1.w2.attempt1.chunk0.json": None})
    assert records(verify_bundle(root, pub)) == ["verdicts/j1.w2.attempt1.chunk0.json"]


def test_missing_judging_records_fail_for_a_finished_job(judged):
    root, pub, priv = judged
    reseal(root, priv, {"judging.json": None, "final_review.md": None})
    fails = judging_failures(verify_bundle(root, pub))
    assert {"judging.json", "final_review.md"} <= {r for r, _ in fails}


def test_decisions_without_judging_json_fail_for_budget_stop(judged):
    root, pub, priv = judged
    result = read(root, "result.json")
    for key in ("outcomes", "accepted_reviews"):
        del result[key]
    result["status"] = "budget_exceeded"
    reseal(root, priv, {"result.json": canonical_json(result), "judging.json": None,
                        "final_review.json": None, "final_review.md": None})
    recs = records(verify_bundle(root, pub))
    assert "decisions/w2.attempt1.f0.json" in recs and "result.json" in recs  # stopped_by not set


def test_allow_same_provider_must_match_job(judged):
    root, pub, priv = judged
    j = read(root, "judging.json")
    j["allow_same_provider"] = False
    reseal(root, priv, {"judging.json": canonical_json(j)})
    fails = judging_failures(verify_bundle(root, pub))
    assert any("allow_same_provider" in d for _, d in fails)


def test_unknown_judging_version_is_one_failure(judged):
    root, pub, priv = judged
    job = read(root, "job.json")
    job["judging_version"] = "99"
    reseal(root, priv, {"job.json": canonical_json(job)})
    rep = verify_bundle(root, pub)
    assert [(f.stage, f.record) for f in rep.failures] == [("judging", "job.json")]


def test_garbage_judging_records_never_raise(judged):
    root, pub, priv = judged
    reseal(root, priv, {"judging.json": b"\xff not json", "result.json": b"[1, 2]",
                        "replies/w1.attempt1.json": b"{}", "decisions/w2.attempt1.f0.json": b"null"})
    rep = verify_bundle(root, pub)
    assert not rep.ok and {f.stage for f in rep.failures} == {"judging"}
    assert rep == verify_bundle(root, pub)  # deterministic
