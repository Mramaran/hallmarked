import json

import pytest

from hallmarked.findings import FindingsLog, note_workaround, scrub

FIELDS = {"ts", "block", "operation", "provider", "model", "openminion_version",
          "outcome", "exception_type", "message", "duration_ms", "tokens",
          "run_id", "workaround"}


def lines(path):
    return [json.loads(x) for x in path.read_text().splitlines()]


def test_ok_call_writes_one_line_with_all_fields(tmp_path):
    path = tmp_path / "deep" / "findings.jsonl"
    log = FindingsLog(path)
    with log.call("review", "run_turn", "echo", "echo-1"):
        pass
    (rec,) = lines(path)
    assert set(rec) == FIELDS
    assert rec["outcome"] == "ok" and rec["exception_type"] is None
    assert (rec["block"], rec["operation"], rec["provider"], rec["model"]) == (
        "review", "run_turn", "echo", "echo-1")
    assert isinstance(rec["duration_ms"], int) and rec["ts"].endswith("+00:00")
    assert rec["tokens"] is None and rec["run_id"] is None and rec["workaround"] is None


def test_exception_is_recorded_scrubbed_and_reraised(tmp_path, monkeypatch):
    monkeypatch.setenv("DEMO_API_KEY", "abc123secretvalue")
    log = FindingsLog(tmp_path / "f.jsonl")
    err = RuntimeError("boom abc123secretvalue sk-proj-AbCdEf1234567890")
    with pytest.raises(RuntimeError) as info:
        with log.call("b", "op", "p", "m"):
            raise err
    assert info.value is err
    (rec,) = lines(tmp_path / "f.jsonl")
    assert rec["outcome"] == "error" and rec["exception_type"] == "RuntimeError"
    assert "abc123secretvalue" not in rec["message"] and "sk-proj-" not in rec["message"]


def test_key_shaped_secret_in_caller_message_is_masked(tmp_path):
    log = FindingsLog(tmp_path / "f.jsonl")
    with log.call("b", "op", "p", "m") as rec:
        rec["message"] = "Authorization: Bearer xyz.abc"
    (out,) = lines(tmp_path / "f.jsonl")
    assert "xyz.abc" not in out["message"]


def test_run_id_tokens_and_workaround_appear(tmp_path):
    log = FindingsLog(tmp_path / "f.jsonl")
    with log.call("b", "op", "p", "m") as rec:
        rec["run_id"] = "r-1"
        rec["tokens"] = {"in": 3, "out": 4}
        note_workaround(rec, "strip console prefix")
    with log.call("b", "op2", "p", "m"):
        pass
    first, second = lines(tmp_path / "f.jsonl")
    assert first["run_id"] == "r-1" and first["tokens"] == {"in": 3, "out": 4}
    assert first["workaround"] == "strip console prefix" and second["workaround"] is None


def test_scrub_plain_text_unchanged():
    assert scrub("hello") == "hello"
