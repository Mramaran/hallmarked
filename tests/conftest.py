import os
import subprocess
from pathlib import Path

import pytest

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
