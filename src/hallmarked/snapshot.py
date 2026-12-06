"""Read-only view of a git repository at a fixed head commit."""
from __future__ import annotations

import io
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import Protocol

IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_SIMPLE_ESCAPES = {"t": "\t", "n": "\n", "r": "\r", '"': '"', "\\": "\\", "a": "\a",
                   "b": "\b", "f": "\f", "v": "\v"}


class SnapshotSource(Protocol):
    base_sha: str
    head_sha: str
    diff: str

    def tree(self) -> frozenset[str]: ...
    def read_lines(self, path: str) -> list[str] | None: ...
    def changed(self) -> dict[str, list[tuple[int, int]]]: ...
    def identifiers(self) -> frozenset[str]: ...
    def patch_applies(self, patch: str) -> bool: ...


class GitError(RuntimeError):
    pass


def is_safe_path(path: str) -> bool:
    if not path or path.startswith("/") or "\\" in path or "\x00" in path:
        return False
    return ".." not in path.split("/")


def _unquote(text: str) -> str | None:
    """Undo git's C-style quoting of a path; None if the text is malformed."""
    if not (len(text) >= 2 and text.startswith('"') and text.endswith('"')):
        return text
    body, out, i = text[1:-1], bytearray(), 0
    while i < len(body):
        ch = body[i]
        if ch != "\\":
            out += ch.encode("utf-8")
            i += 1
        elif i + 1 < len(body) and body[i + 1] in _SIMPLE_ESCAPES:
            out += _SIMPLE_ESCAPES[body[i + 1]].encode()
            i += 2
        elif re.fullmatch(r"[0-3][0-7]{2}", body[i + 1:i + 4]):
            out.append(int(body[i + 1:i + 4], 8))
            i += 4
        else:
            return None
    return out.decode("utf-8", errors="replace")


def _new_side_path(line: str) -> str | None:
    """Path from a '+++ ' header line; None for /dev/null or anything without a b/ prefix."""
    raw = line[4:].rstrip("\r\n").rstrip("\t")
    if raw == "/dev/null":
        return None
    path = _unquote(raw)
    if path is None or not path.startswith("b/"):
        return None
    return path[2:] or None


def patch_paths(patch: str) -> list[str]:
    out: list[str] = []
    for line in patch.splitlines():
        if line.startswith("+++ "):
            path = _new_side_path(line)
            if path is not None:
                out.append(path)
    return out


def parse_changed(diff: str) -> dict[str, list[tuple[int, int]]]:
    result: dict[str, list[tuple[int, int]]] = {}
    current: str | None = None
    old_left = new_left = 0
    for line in diff.split("\n"):
        if old_left > 0 or new_left > 0:  # inside a hunk body: never a header
            if line.startswith("+"):
                new_left -= 1
            elif line.startswith("-"):
                old_left -= 1
            elif line.startswith("\\"):
                pass
            else:
                old_left -= 1
                new_left -= 1
            continue
        if line.startswith("diff --git "):
            current = None
        elif line.startswith("+++ "):
            current = _new_side_path(line)
        elif line.startswith("@@") and current is not None:
            m = _HUNK_RE.match(line)
            if not m:
                continue
            old_left = int(m.group(2)) if m.group(2) is not None else 1
            start = int(m.group(3))
            count = int(m.group(4)) if m.group(4) is not None else 1
            new_left = count
            if count > 0:
                result.setdefault(current, []).append((start, start + count - 1))
    return result


def _skip_unsafe_members(member: tarfile.TarInfo, dest: str) -> tarfile.TarInfo | None:
    """The stdlib 'data' filter, but members it rejects (e.g. absolute or escaping
    symlinks) are left out instead of aborting the whole extraction."""
    try:
        return tarfile.data_filter(member, dest)
    except tarfile.FilterError:
        return None


class GitSnapshot:
    def __init__(self, repo_dir: Path, base: str, head: str):
        self.repo_dir = Path(repo_dir)
        self.head_sha = self._git("rev-parse", "--verify", f"{head}^{{commit}}").decode().strip()
        base_sha = self._git("rev-parse", "--verify", f"{base}^{{commit}}").decode().strip()
        self.base_sha = self._git("merge-base", base_sha, self.head_sha).decode().strip()
        self.diff = self._git(
            "-c", "diff.noprefix=false", "-c", "core.quotepath=false",
            "diff", "--no-color", "--no-ext-diff", "--src-prefix=a/", "--dst-prefix=b/",
            "-U3", self.base_sha, self.head_sha,
        ).decode("utf-8", errors="replace")
        self._tree: frozenset[str] | None = None

    def _git(self, *args: str, stdin: bytes | None = None, ok: tuple[int, ...] = (0,),
             cwd: Path | None = None) -> bytes:
        argv = ["git", *(["-C", str(self.repo_dir)] if cwd is None else []), *args]
        done = subprocess.run(argv, input=stdin, capture_output=True, cwd=cwd, check=False)
        if done.returncode not in ok:
            err = done.stderr.decode("utf-8", errors="replace").strip()
            raise GitError(f"git {' '.join(args[:3])} failed ({done.returncode}): {err}")
        return done.stdout

    def tree(self) -> frozenset[str]:
        if self._tree is None:
            raw = self._git("ls-tree", "-r", "--name-only", "-z", self.head_sha)
            self._tree = frozenset(p.decode("utf-8", errors="replace")
                                   for p in raw.split(b"\x00") if p)
        return self._tree

    def read_lines(self, path: str) -> list[str] | None:
        if not is_safe_path(path) or path not in self.tree():
            return None
        try:
            raw = self._git("cat-file", "blob", f"{self.head_sha}:{path}")
        except GitError:  # gitlink (submodule) entry or undecodable name
            return None
        return raw.decode("utf-8", errors="replace").splitlines()

    def changed(self) -> dict[str, list[tuple[int, int]]]:
        return parse_changed(self.diff)

    def identifiers(self) -> frozenset[str]:
        raw = self._git("grep", "-ohIE", IDENT_RE.pattern, self.head_sha, ok=(0, 1))
        return frozenset(raw.decode("utf-8", errors="replace").split())

    def patch_applies(self, patch: str) -> bool:
        try:
            if not all(is_safe_path(p) for p in patch_paths(patch)):
                return False
            archive = self._git("archive", "--format=tar", self.head_sha)
            with tempfile.TemporaryDirectory() as tmp:
                with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
                    tar.extractall(tmp, filter=_skip_unsafe_members)
                done = subprocess.run(
                    ["git", "apply", "--check", "-"], input=patch.encode("utf-8", errors="replace"),
                    capture_output=True, cwd=tmp, check=False,
                )
            return done.returncode == 0
        except (GitError, OSError, tarfile.TarError, ValueError):
            return False
