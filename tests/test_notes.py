import base64
import json
import shutil

import pytest
from typer.testing import CliRunner

from hallmarked.bundle import BundleWriter
from hallmarked.canon import canonical_json
from hallmarked.checks import CHECKS_VERSION
from hallmarked.cli import app
from hallmarked.notes import build_notes, check_recommendations, row_id
from test_canary import fast_canary  # noqa: F401  (fixture)
from test_verify_judging import judged, judged_live, read, reseal  # noqa: F401  (fixtures)

runner = CliRunner()


def _result(**kw) -> dict:
    base = dict(block="skills", name="load", status="worked", reason="", provider="prov-a", model="m-a",
                duration_ms=5, details={}, offline=False, openminion_version="0.1.25", findings=[])
    base.update(kw)
    return base


def live(block, name, provider="prov-a", **kw):
    return _result(block=block, name=name, provider=provider, **kw)


def echo(block, name, **kw):
    return _result(block=block, name=name, provider="echo", model="echo", offline=True, **kw)


def probe_bundle(root, priv, name, results, job_id=None, declared=()):
    job = {"id": job_id or name, "kind": "probe", "checks_version": CHECKS_VERSION, "offline": False,
           "probes": [{"block": b, "name": n, "needs_live": False} for b, n in declared]}
    w = BundleWriter(root / name, job)
    for r in results:
        w.add_json(f"probes/{r['block']}.{r['name']}.{r['provider']}.json", r, kind="probe_result")
    w.close(priv)
    return root / name


def key_file(tmp_path, pub):
    p = tmp_path / "k.pub"
    p.write_text(base64.b64encode(pub).decode() + "\n")
    return p


@pytest.fixture
def scan_root(tmp_path):
    root = tmp_path / "scan"
    root.mkdir()
    return root


def notes_for(root, pub):
    return build_notes(root, pub)


# -- matrix ------------------------------------------------------------------------------------

def test_live_cell_has_status_reason_and_bundle_path(judged_live, scan_root):
    _, pub, priv = judged_live
    probe_bundle(scan_root, priv, "pb1", [live("skills", "load", status="worked_with_workaround",
                                               reason="needed a retry")])
    n = notes_for(scan_root, pub)
    assert "worked with workaround" in n.building_blocks and "needed a retry" in n.building_blocks
    assert "`pb1`" in n.building_blocks
    assert row_id("probe", "skills", "load", "prov-a") in n.row_ids
    assert "| Probe | prov-a |" in n.building_blocks


def test_offline_probe_never_fills_a_live_cell(judged_live, scan_root):
    _, pub, priv = judged_live
    probe_bundle(scan_root, priv, "pb-echo", [echo("skills", "load")], declared=[("skills", "load")])
    n = notes_for(scan_root, pub)
    matrix = n.building_blocks.split("## Roles in real jobs")[0]
    assert "No live probe results" in matrix and "echo" not in matrix.split("## Matrix")[1]
    assert row_id("probe", "skills", "load", "echo") not in n.row_ids
    assert row_id("offline", "skills", "load") in n.row_ids
    off = n.building_blocks.split("## Offline (echo) results")[1].split("## Not run")[0]
    assert "worked (offline)" in off
    assert "never run against a live provider" in n.building_blocks.split("## Not run")[1]
    assert any("offline results" in e.reason and e.path == "pb-echo" for e in n.excluded)


def test_mixed_bundle_keeps_echo_out_of_live_provider_columns(judged_live, scan_root):
    _, pub, priv = judged_live
    probe_bundle(scan_root, priv, "mix", [echo("skills", "load"), live("skills", "load", reason="")])
    n = notes_for(scan_root, pub)
    matrix = n.building_blocks.split("## Matrix")[1].split("## Roles")[0]
    assert "prov-a" in matrix and "echo" not in matrix and "(offline)" not in matrix


def test_not_run_is_not_shown_as_tested(judged_live, scan_root):
    _, pub, priv = judged_live
    probe_bundle(scan_root, priv, "pb", [live("daemon", "start", status="not_run", reason="no daemon in test")])
    n = notes_for(scan_root, pub)
    matrix = n.building_blocks.split("## Matrix")[1].split("## Roles")[0]
    assert "**not run**" in matrix and "worked" not in matrix
    nr = n.building_blocks.split("## Not run")[1]
    assert "no daemon in test" in nr and row_id("notrun", "daemon", "start", "prov-a") in n.row_ids


def test_latest_bundle_per_provider_wins(judged_live, scan_root):
    _, pub, priv = judged_live
    probe_bundle(scan_root, priv, "old", [live("skills", "load", status="failed", reason="old failure")],
                 job_id="2026-01")
    probe_bundle(scan_root, priv, "new", [live("skills", "load", reason="")], job_id="2026-02")
    n = notes_for(scan_root, pub)
    matrix = n.building_blocks.split("## Matrix")[1].split("## Roles")[0]
    assert "`new`" in matrix and "old failure" not in matrix


def test_unverifiable_bundle_is_excluded_and_listed(judged_live, scan_root):
    _, pub, priv = judged_live
    good = probe_bundle(scan_root, priv, "good", [live("skills", "load")])
    shutil.copytree(good, scan_root / "tampered")
    f = scan_root / "tampered" / "probes" / "skills.load.prov-a.json"
    f.write_text(f.read_text().replace('"worked"', '"failed"'))
    n = notes_for(scan_root, pub)
    assert [e.path for e in n.excluded if "verify" in e.reason] == ["tampered"]
    assert "`tampered`" in n.building_blocks.split("## Excluded bundles")[1]
    assert "`tampered`" not in n.building_blocks.split("## Excluded bundles")[0]


def test_bundle_signed_by_another_key_is_excluded(judged_live, scan_root):
    from hallmarked.signing import generate_keypair
    _, pub, _ = judged_live
    other_priv, _ = generate_keypair()
    probe_bundle(scan_root, other_priv, "foreign", [live("skills", "load")])
    n = notes_for(scan_root, pub)
    assert [e.path for e in n.excluded] == ["foreign"] and "No live probe results" in n.building_blocks


# -- job bundles -------------------------------------------------------------------------------

def test_offline_job_bundle_is_excluded_and_listed(judged, scan_root):
    root, pub, _ = judged
    shutil.copytree(root, scan_root / "echo-job")
    n = notes_for(scan_root, pub)
    assert [(e.path, e.reason) for e in n.excluded] == [("echo-job", "offline job")]
    assert "No counted real jobs" in n.learned and "`echo-job`" in n.learned.split("## Excluded bundles")[1]


def test_canary_job_bundle_is_excluded_and_listed(fast_canary, scan_root):  # noqa: F811
    can_root, can_pub, _, _ = fast_canary
    shutil.copytree(can_root, scan_root / "canary")
    n = notes_for(scan_root, can_pub)
    assert [e.path for e in n.excluded] == ["canary"] and "No counted real jobs" in n.learned


def test_reliability_row_cites_its_bundle(judged_live, scan_root):
    root, pub, _ = judged_live
    shutil.copytree(root, scan_root / "job1")
    n = notes_for(scan_root, pub)
    rid = row_id("reliability", "model-w1", "code-review@1")
    assert rid in n.row_ids
    line = next(ln for ln in n.learned.splitlines() if f"row:{rid}`" in ln)
    assert "`job1`" in line and "100.0%" in line


def test_memory_fallback_is_shown_instead_of_worked(judged_live, scan_root):
    root, pub, priv = judged_live
    job = read(root, "job.json")
    assert {r["role"] for r in job["memory"].values()} == {"fallback:lessons_file"}  # what the orchestrator wrote
    shutil.copytree(root, scan_root / "job1")
    probe_bundle(scan_root, priv, "pb", [live("memory", "recall", provider="prov-a", reason="")])
    n = notes_for(scan_root, pub)
    matrix = n.building_blocks.split("## Matrix")[1].split("## Roles")[0]
    assert "**fallback:lessons_file** (probe: worked)" in matrix
    assert "**worked**" not in matrix
    assert row_id("role", "memory", "prov-a", "fallback:lessons_file") in n.row_ids


def test_failure_kinds_and_workarounds_come_from_findings_logs(judged_live, scan_root):
    root, pub, priv = judged_live
    bad = {"block": "agent", "operation": "run", "provider": "prov-a", "model": "m", "outcome": "error",
           "exception_type": "TimeoutError", "workaround": None}
    wk = {"block": "memory", "operation": "memory blocks pin", "provider": "prov-b", "model": "m",
          "outcome": "ok", "exception_type": None, "workaround": "pin needs --agent-id"}
    reseal(root, priv, {"findings/w1.json": canonical_json({"lines": [bad, bad, wk]})})
    shutil.copytree(root, scan_root / "job1")
    n = notes_for(scan_root, pub)
    fail = next(ln for ln in n.learned.splitlines() if "TimeoutError" in ln)
    assert "| 2 |" in fail and "`job1`" in fail and "prov-a" in fail
    work = next(ln for ln in n.learned.splitlines() if "pin needs --agent-id" in ln)
    assert "memory.memory blocks pin" in work and "`job1`" in work


# -- determinism and CLI -----------------------------------------------------------------------

def _cli(tmp_path, root, pub, out, *extra):
    return runner.invoke(app, ["notes", "--bundles", str(root), "--public-key", str(key_file(tmp_path, pub)),
                               "--out", str(out), *extra])


def test_output_is_byte_identical_and_has_no_absolute_paths(judged_live, scan_root, tmp_path):
    root, pub, priv = judged_live
    shutil.copytree(root, scan_root / "job1")
    probe_bundle(scan_root, priv, "pb", [live("skills", "load"), live("memory", "recall", reason="r | x"),
                                         echo("skills", "load")])
    o1, o2 = tmp_path / "o1", tmp_path / "o2"
    assert _cli(tmp_path, scan_root, pub, o1).exit_code == 0
    assert _cli(tmp_path, scan_root, pub, o2).exit_code == 0
    for name in ("BUILDING_BLOCKS_TESTED.md", "WHAT_WE_LEARNED.md"):
        a, b = (o1 / name).read_bytes(), (o2 / name).read_bytes()
        assert a == b and a
        assert str(tmp_path).encode() not in a
    assert "r \\| x" in (o1 / "BUILDING_BLOCKS_TESTED.md").read_text()


def test_recommendations_are_appended_verbatim_when_citations_exist(judged_live, scan_root, tmp_path):
    root, pub, priv = judged_live
    probe_bundle(scan_root, priv, "pb", [live("skills", "load")])
    out = tmp_path / "out"
    out.mkdir()
    rec = f"# Recs\n\nIntro line.\n\n- Keep skills as is [row:{row_id('probe', 'skills', 'load', 'prov-a')}].\n"
    (out / "WHAT_WE_LEARNED.recommendations.md").write_text(rec)
    r = _cli(tmp_path, scan_root, pub, out)
    assert r.exit_code == 0, r.output
    assert (out / "WHAT_WE_LEARNED.md").read_text().endswith(rec)


def test_missing_row_citation_exits_1_and_writes_nothing(judged_live, scan_root, tmp_path):
    _, pub, priv = judged_live
    probe_bundle(scan_root, priv, "pb", [live("skills", "load")])
    out = tmp_path / "out"
    out.mkdir()
    (out / "WHAT_WE_LEARNED.recommendations.md").write_text("- Do it [row:probe.nope.nope.prov-a]\n")
    r = _cli(tmp_path, scan_root, pub, out)
    assert r.exit_code == 1 and "probe.nope.nope.prov-a" in r.output
    assert not (out / "WHAT_WE_LEARNED.md").exists() and not (out / "BUILDING_BLOCKS_TESTED.md").exists()


def test_uncited_recommendation_exits_1(judged_live, scan_root, tmp_path):
    _, pub, priv = judged_live
    probe_bundle(scan_root, priv, "pb", [live("skills", "load")])
    out = tmp_path / "out"
    out.mkdir()
    (out / "WHAT_WE_LEARNED.recommendations.md").write_text("- Do it with no evidence\n")
    assert _cli(tmp_path, scan_root, pub, out).exit_code == 1


def test_check_recommendations_pure():
    ids = {"a.b", "c"}
    assert check_recommendations("header only\n\nplain text [row:<id>]\n", ids) == []
    assert check_recommendations("- x [row:a.b]\n  continued [row:c]\n1. y [row:c]\n", ids) == []
    assert len(check_recommendations("- x [row:zzz]\n- y\n", ids)) == 2


def test_usage_errors_exit_2(judged_live, scan_root, tmp_path):
    _, pub, _ = judged_live
    out = tmp_path / "out"
    assert _cli(tmp_path, tmp_path / "nope", pub, out).exit_code == 2
    assert runner.invoke(app, ["notes", "--bundles", str(scan_root), "--out", str(out)]).exit_code == 2  # no pin
    bad = tmp_path / "bad.pub"
    bad.write_text("not a key")
    assert runner.invoke(app, ["notes", "--bundles", str(scan_root), "--public-key", str(bad),
                               "--out", str(out)]).exit_code == 2
    r = _cli(tmp_path, scan_root, pub, out, "--recommendations", str(tmp_path / "missing.md"))
    assert r.exit_code == 2


def test_committed_recommendations_file_is_valid_and_empty():
    from pathlib import Path
    text = (Path(__file__).resolve().parent.parent / "docs" / "WHAT_WE_LEARNED.recommendations.md").read_text()
    assert check_recommendations(text, frozenset()) == []
