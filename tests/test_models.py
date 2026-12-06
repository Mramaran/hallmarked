import json

from hallmarked.models import Severity, parse_review

VALID = {"summary": "s", "no_issues_found": False, "findings": [{
    "file": "a.py", "line_start": 2, "line_end": 3, "quote": "x = compute()",
    "claim": "c", "severity": "major", "severity_reason": "r"}]}


def test_parse_valid_review():
    review, err = parse_review(json.dumps(VALID))
    assert err is None and review.findings[0].severity is Severity.major


def test_parse_rejects_prose_around_json():
    review, err = parse_review("Here is my review:\n" + json.dumps(VALID))
    assert review is None and "JSON" in err


def test_parse_rejects_top_level_list():
    review, err = parse_review("[]")
    assert review is None and err


def test_no_issues_with_findings_is_invalid():
    review, err = parse_review(json.dumps({**VALID, "no_issues_found": True}))
    assert review is None and "no_issues_found" in err


def test_line_end_before_start_is_invalid():
    bad = json.loads(json.dumps(VALID)); bad["findings"][0]["line_end"] = 1
    assert parse_review(json.dumps(bad))[0] is None


def test_unknown_field_is_invalid():
    bad = json.loads(json.dumps(VALID)); bad["findings"][0]["confidence"] = 0.9
    assert parse_review(json.dumps(bad))[0] is None


def test_no_issues_true_with_no_findings_is_valid():
    review, err = parse_review('{"summary": "clean", "no_issues_found": true}')
    assert err is None and review.findings == []
