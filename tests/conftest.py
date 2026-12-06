import os
import subprocess
from pathlib import Path

import pytest

from hallmarked.models import Finding
from hallmarked.rubric import load_rubric
from hallmarked.snapshot import GitSnapshot

BASE = {"a.py": "def f():\n    return 1\n", "keep.py": "KEEP = 1\n"}
HEAD = {"a.py": "def f():\n    value = compute_total()\n    return value\n",
        "crlf.txt": b"first line\r\nsecond line\r\n", "blob.bin": b"\xff\xfe\x00\x01"}
RUBRIC_DIR = Path(__file__).resolve().parent.parent / "rubrics" / "code-review"

# Isolate fixture repos from the developer's global/system git config
# (core.autocrlf, init.defaultBranch, commit signing, hooks templates ...).
_ISOLATED_ENV = {
    **os.environ,
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_SYSTEM": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
}


def _git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), *args],
        env=_ISOLATED_ENV, capture_output=True, check=True,
    )
    return done.stdout.decode("utf-8", errors="replace").strip()


def _write(repo: Path, files: dict) -> None:
    for name, content in files.items():
        target = repo / name
        if content is None:
            target.unlink()
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        data = content.encode("utf-8") if isinstance(content, str) else content
        target.write_bytes(data)  # binary mode: bytes land exactly as given


@pytest.fixture
def make_repo(tmp_path):
    def build(files_base, files_head):
        repo = tmp_path / "repo"
        repo.mkdir()
        _git(repo, "init", "-q")
        for key, value in (
            ("user.name", "Test"), ("user.email", "test@example.invalid"),
            ("commit.gpgsign", "false"), ("core.autocrlf", "false"),
        ):
            _git(repo, "config", key, value)
        _write(repo, files_base)
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "base")
        base = _git(repo, "rev-parse", "HEAD")
        _write(repo, files_head)
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "head")
        head = _git(repo, "rev-parse", "HEAD")
        return repo, base, head

    return build


def finding(**overrides) -> Finding:
    data = dict(file="a.py", line_start=2, line_end=2, quote="value = compute_total()",
                claim="total is computed without validation", severity="major",
                severity_reason="r", symbols=["compute_total"])
    data.update(overrides)
    return Finding(**data)


@pytest.fixture
def snap(make_repo):
    return GitSnapshot(*make_repo(BASE, HEAD))


@pytest.fixture
def rubric():
    return load_rubric(RUBRIC_DIR)
