"""Review schema and check-result models."""
from __future__ import annotations

import json
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator


class Severity(StrEnum):
    critical = "critical"
    major = "major"
    minor = "minor"
    nit = "nit"


class FindingStatus(StrEnum):
    upheld = "upheld"
    misplaced = "misplaced"
    fabricated = "fabricated"
    unsupported = "unsupported"


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file: str
    line_start: int = Field(ge=1)
    line_end: int
    quote: str
    claim: str = Field(min_length=1)
    severity: Severity
    severity_reason: str = ""
    symbols: list[str] = []
    outside_diff: bool = False
    suggested_patch: str | None = None

    @model_validator(mode="after")
    def _line_order(self) -> Finding:
        if self.line_end < self.line_start:
            raise ValueError("line_end must be >= line_start")
        return self


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: str
    no_issues_found: bool
    findings: list[Finding] = []

    @model_validator(mode="after")
    def _no_issues_means_no_findings(self) -> Review:
        if self.no_issues_found and self.findings:
            raise ValueError("no_issues_found is true but findings is not empty")
        return self


class CheckOutcome(BaseModel):
    name: str
    passed: bool
    detail: str


class FindingCheck(BaseModel):
    index: int
    status: FindingStatus
    outcomes: list[CheckOutcome]
    corrected_line_start: int | None = None
    corrected_line_end: int | None = None
    patch_applies: bool | None = None  # None = no patch given


class ReviewCheck(BaseModel):
    checks_version: str
    schema_valid: bool
    schema_error: str | None = None
    findings: list[FindingCheck] = []
    fabricated: int = 0
    passed: int = 0  # upheld + misplaced
    unsupported: int = 0
    mechanically_acceptable: bool = False


def parse_review(raw_text: str) -> tuple[Review | None, str | None]:
    """Strictly parse a review: the whole text must be one JSON object. Never raises."""
    try:
        data = json.loads(raw_text.strip())
    except (ValueError, RecursionError) as exc:
        return None, f"not a single JSON object: {exc}"
    if not isinstance(data, dict):
        return None, f"not a single JSON object: top level is {type(data).__name__}"
    try:
        return Review.model_validate(data), None
    except ValidationError as exc:
        return None, str(exc)
