from hallmarked import tools
from hallmarked.tools import (
    MAX_DIFF_CHARS, MAX_LINES, build_agent_tools, list_changed_files, read_diff,
    read_file_lines, symbol_exists,
)


def test_list_changed_files(snap):
    out = list_changed_files(snap)
    assert [e["path"] for e in out] == sorted(e["path"] for e in out)
    entry = next(e for e in out if e["path"] == "a.py")
    assert entry["ranges"] and all(isinstance(r, list) and len(r) == 2 for r in entry["ranges"])
    assert entry["ranges"][0][0] <= 2 <= entry["ranges"][0][1]


def test_read_file_lines_normal(snap):
    out = read_file_lines(snap, "a.py", 1, 2)
    assert out == {"path": "a.py", "start": 1, "end": 2,
                   "lines": ["1: def f():", "2:     value = compute_total()"]}


def test_read_file_lines_unsafe_and_missing(snap):
    for bad in ("../x", "/etc/passwd", "nope.py"):
        out = read_file_lines(snap, bad, 1, 2)
        assert "error" in out and "lines" not in out


def test_read_file_lines_caps_at_200(tmp_path, make_repo):
    from hallmarked.snapshot import GitSnapshot
    big = "".join(f"line{i}\n" for i in range(1, 501))
    s = GitSnapshot(*make_repo({"x.txt": "a\n"}, {"x.txt": big}))
    out = read_file_lines(s, "x.txt", 1, 500)
    assert len(out["lines"]) == MAX_LINES == 200
    assert out["end"] == 200 and out["lines"][-1] == "200: line200"
    tail = read_file_lines(s, "x.txt", 495, 900)
    assert tail["end"] == 500 and len(tail["lines"]) == 6


def test_read_diff_section_and_unknown(snap):
    section = read_diff(snap, "a.py")
    assert section.startswith("diff --git a/a.py b/a.py")
    assert "compute_total" in section and "crlf.txt" not in section
    assert read_diff(snap, "nope.py") == ""


def test_read_diff_truncates(make_repo):
    from hallmarked.snapshot import GitSnapshot
    big = "".join(f"line number {i}\n" for i in range(3000))
    s = GitSnapshot(*make_repo({"x.txt": "a\n"}, {"x.txt": big}))
    out = read_diff(s, "x.txt")
    assert len(out) <= MAX_DIFF_CHARS == 12000
    assert "truncated" in out.splitlines()[-1]


def test_symbol_exists(snap):
    assert symbol_exists(snap, "compute_total") is True
    assert symbol_exists(snap, "not_a_symbol") is False


def test_build_agent_tools_names(snap):
    built = build_agent_tools(snap)
    assert len(built) == 4 and all(callable(t) for t in built)
    names = {t.tool_decl.name for t in built}
    assert names == {"snapshot.list_changed_files", "snapshot.read_file_lines",
                     "snapshot.read_diff", "snapshot.symbol_exists"}
    by = {t.tool_decl.name: t for t in built}
    assert by["snapshot.symbol_exists"](name="compute_total") is True
    assert by["snapshot.read_file_lines"](path="a.py", start=1, end=1)["lines"] == ["1: def f():"]
    assert all(t.tool_decl.min_scope == "READ_ONLY" and t.tool_decl.idempotent for t in built)
    assert tools  # module import stays lazy for openminion
