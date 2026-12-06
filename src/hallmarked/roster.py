"""Roster: which workers, providers and models a job uses, the spec's roster rules, and preflight."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

from hallmarked.findings import scrub
from hallmarked.worker import _cli

ECHO = "echo"
DEFAULT_CONCURRENCY = 2
_PREFLIGHT_TIMEOUT_S = 180
_MSG_TAIL = 300


def normalise_model(model: str) -> str:
    """Identity of a model across providers: lowercase, provider prefix such as 'openai/' removed."""
    return model.strip().lower().rsplit("/", 1)[-1]


class WorkerSpec(BaseModel):
    id: str = Field(pattern=r"^[A-Za-z0-9_-]+$")
    provider: str = Field(min_length=1)
    model: str = Field(min_length=1)

    @field_validator("provider", "model")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("must not be blank")
        return v


class Roster(BaseModel):
    workers: list[WorkerSpec]
    concurrency: dict[str, int] = Field(default_factory=lambda: {"cortensor-portal": 1})

    @model_validator(mode="after")
    def _unique_ids(self) -> "Roster":
        ids = [w.id for w in self.workers]
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        if dupes:
            raise ValueError(f"duplicate worker ids: {dupes}")
        return self

    @field_validator("concurrency")
    @classmethod
    def _positive(cls, v: dict[str, int]) -> dict[str, int]:
        if any(n < 1 for n in v.values()):
            raise ValueError("concurrency limits must be at least 1")
        return v

    def concurrency_for(self, provider: str) -> int:
        return self.concurrency.get(provider, DEFAULT_CONCURRENCY)


class RosterVerdict(BaseModel):
    ok: bool
    reduced: bool = False
    offline: bool = False
    reasons: list[str] = Field(default_factory=list)


def load_roster(path: Path) -> Roster:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: roster must be a mapping with a `workers` list")
    return Roster.model_validate(data)


def check_roster(roster: Roster, allow_echo: bool) -> RosterVerdict:
    reasons: list[str] = []
    workers = roster.workers
    if not workers:
        return RosterVerdict(ok=False, reasons=["roster has no workers"])
    echo = [w for w in workers if w.provider == ECHO]
    offline = bool(echo) and allow_echo
    if echo and not allow_echo:
        reasons.append("provider 'echo' is only allowed with --allow-echo")
    if echo and len(echo) != len(workers):
        reasons.append("echo workers cannot be mixed with live providers")
    models = {normalise_model(w.model) for w in workers}
    providers = {w.provider for w in workers}
    if not offline:
        if len(models) < 2:
            reasons.append("need at least two different models "
                           "(the same model through two providers counts once)")
        if len(providers) < 2:
            reasons.append("need at least two different providers")
    reduced = len(models) < len(workers)
    return RosterVerdict(ok=not reasons, reduced=reduced,
                         offline=offline, reasons=reasons)


def _failed(reason: str, checks: list[dict] | None = None, summary: Any = None) -> dict:
    return {"ok": False, "summary": summary if isinstance(summary, dict) else {},
            "failed_checks": checks or [], "reason": scrub(reason)[:_MSG_TAIL * 2]}


def preflight(worker_home: Path) -> dict:
    """Run `openminion doctor --check-turn --json` for one worker home. Never raises."""
    env = {**os.environ, "OPENMINION_HOME": str(worker_home)}
    argv = [_cli(), "doctor", "--check-turn", "--json"]
    try:
        done = subprocess.run(argv, env=env, capture_output=True, text=True,
                              timeout=_PREFLIGHT_TIMEOUT_S, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _failed(f"doctor failed to run: {type(exc).__name__}: {exc}")
    try:
        data = json.loads(done.stdout)
    except ValueError:
        tail = scrub((done.stdout.strip() or done.stderr.strip()))[-_MSG_TAIL:]
        return _failed(f"doctor exited {done.returncode} without JSON on stdout: {tail}")
    if not isinstance(data, dict):
        return _failed(f"doctor exited {done.returncode} with non-object JSON")
    summary = data.get("summary") if isinstance(data.get("summary"), dict) else {}
    checks = [c for c in data.get("checks") or [] if isinstance(c, dict)]
    failed = [{"name": scrub(str(c.get("id") or c.get("name") or "?")),
               "message": scrub(str(c.get("message") or c.get("summary") or ""))[:_MSG_TAIL]}
              for c in checks if c.get("status") == "fail"]
    ok = summary.get("ok") is True and not failed and done.returncode == 0
    out = {"ok": ok, "summary": summary, "failed_checks": failed}
    if not ok:
        why = []
        if done.returncode != 0:
            why.append(f"doctor exited {done.returncode}")
        if summary.get("ok") is not True:
            why.append("summary.ok is not true")
        if failed:
            why.append(f"{len(failed)} failing check(s)")
        out["reason"] = "; ".join(why)
    return out
