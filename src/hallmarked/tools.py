"""Read-only tools that let reviewer agents inspect the pinned snapshot."""
from __future__ import annotations

from typing import Any

from hallmarked.snapshot import IDENT_RE, SnapshotSource, is_safe_path

MAX_LINES = 200
MAX_DIFF_CHARS = 12000
_TRUNC_MARKER = "\n... [diff truncated]"


def list_changed_files(src: SnapshotSource) -> list[dict]:
    return [{"path": p, "ranges": [[s, e] for s, e in rs]}
            for p, rs in sorted(src.changed().items())]


def read_file_lines(src: SnapshotSource, path: str, start: int, end: int) -> dict:
    if not isinstance(path, str) or not is_safe_path(path):
        return {"error": "unsafe path"}
    lines = src.read_lines(path)
    if lines is None:
        return {"error": f"no such file in snapshot: {path}"}
    start = max(1, int(start))
    end = min(int(end), start + MAX_LINES - 1, len(lines))
    if end < start:
        return {"path": path, "start": start, "end": end, "lines": []}
    return {"path": path, "start": start, "end": end,
            "lines": [f"{n}: {lines[n - 1]}" for n in range(start, end + 1)]}


def read_diff(src: SnapshotSource, path: str) -> str:
    header = f"diff --git a/{path} b/{path}"
    out: list[str] = []
    inside = False
    for line in src.diff.split("\n"):
        if line.startswith("diff --git "):
            inside = line == header
        if inside:
            out.append(line)
    text = "\n".join(out)
    if len(text) > MAX_DIFF_CHARS:
        text = text[:MAX_DIFF_CHARS - len(_TRUNC_MARKER)] + _TRUNC_MARKER
    return text


def symbol_exists(src: SnapshotSource, name: str) -> bool:
    return bool(IDENT_RE.fullmatch(name)) and name in src.identifiers()


def build_agent_tools(src: SnapshotSource) -> list:
    from openminion import tool  # lazy: importing openminion is slow

    def deco(fn_name: str, description: str):
        return tool(name=f"snapshot.{fn_name}", description=description,
                    min_scope="READ_ONLY", idempotent=True)

    @deco("list_changed_files", "List files changed by the PR with their changed line ranges.")
    def list_changed_files_tool() -> list[dict[str, Any]]:
        return list_changed_files(src)

    @deco("read_file_lines", "Read lines start..end (1-based, inclusive, max 200) of a file at the PR head.")
    def read_file_lines_tool(path: str, start: int, end: int) -> dict[str, Any]:
        return read_file_lines(src, path, start, end)

    @deco("read_diff", "Return the PR diff section for one file (truncated at 12000 characters).")
    def read_diff_tool(path: str) -> str:
        return read_diff(src, path)

    @deco("symbol_exists", "Check whether an identifier appears anywhere in the PR head snapshot.")
    def symbol_exists_tool(name: str) -> bool:
        return symbol_exists(src, name)

    return [list_changed_files_tool, read_file_lines_tool, read_diff_tool, symbol_exists_tool]
