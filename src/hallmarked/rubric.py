"""Rubric configuration: which mechanical checks run and what counts as acceptable."""
from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel

from hallmarked.canon import sha256_hex


class CheckConfig(BaseModel):
    min_quote_chars: int = 8
    max_quote_window: int = 200
    require_severity_reason: bool = True
    check_symbols: bool = True
    check_patch: bool = True


class AcceptConfig(BaseModel):
    max_fabricated: int = 0
    min_passed: int = 1
    allow_no_issues: bool = True


class Rubric(BaseModel):
    name: str
    version: int
    checks: CheckConfig = CheckConfig()
    accept: AcceptConfig = AcceptConfig()
    judge_questions: list[str] = []


def load_rubric(rubric_dir: Path) -> Rubric:
    data = yaml.safe_load((Path(rubric_dir) / "criteria.yaml").read_text(encoding="utf-8"))
    return Rubric.model_validate(data)


def rubric_hash(rubric_dir: Path) -> str:
    rubric_dir = Path(rubric_dir)
    return sha256_hex((rubric_dir / "criteria.yaml").read_bytes() + b"\0"
                      + (rubric_dir / "SKILL.md").read_bytes())
