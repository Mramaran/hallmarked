"""Judge verdict schema, strict verdict parsing and the deterministic judge message."""
from __future__ import annotations

import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from hallmarked.models import Finding, validation_text
from hallmarked.roster import WorkerSpec, normalise_model

JUDGING_VERSION = "1"
SUPPORTED_JUDGING_VERSIONS = frozenset({"1"})
VERDICT_KEY = "verdicts"
MESSAGE_LIMIT = 11000
_FIELD_CLIP = 3000
_SMALL_CLIP = 500


class CriterionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    result: Literal["pass", "fail", "unsure"]
    reason: str


class FindingVerdict(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_index: int = Field(ge=0)
    criteria: list[CriterionResult]
    overall: Literal["uphold", "reject", "unsure"]


class Verdict(BaseModel):
    model_config = ConfigDict(extra="forbid")

    verdicts: list[FindingVerdict]


def parse_verdict(text: str, finding_indexes: list[int],
                  n_questions: int) -> tuple[dict[int, FindingVerdict], str | None]:
    """Strictly parse a judge reply (the whole text is one JSON object). Never raises.
    Entries for unknown indexes, duplicates or with the wrong criteria count are dropped and
    noted in the error text; an index that is missing from the result is treated as unsure by
    the caller. The error text contains no input values."""
    try:
        data = json.loads(text.strip())
    except json.JSONDecodeError as exc:
        return {}, f"not a single JSON object: invalid JSON at line {exc.lineno} column {exc.colno}"
    except RecursionError:
        return {}, "not a single JSON object: nesting too deep"
    except ValueError:
        return {}, "not a single JSON object: number too large"
    if not isinstance(data, dict):
        kind = {list: "list", str: "str", bool: "bool", int: "int", float: "float",
                type(None): "null"}.get(type(data), "value")
        return {}, f"not a single JSON object: top level is {kind}"
    try:
        verdict = Verdict.model_validate(data)
    except ValidationError as exc:
        return {}, validation_text(exc)

    counts: dict[int, int] = {}
    for entry in verdict.verdicts:
        counts[entry.finding_index] = counts.get(entry.finding_index, 0) + 1
    duplicated = {i for i, n in counts.items() if n > 1}
    allowed = set(finding_indexes)
    kept: dict[int, FindingVerdict] = {}
    unknown = wrong_len = contradiction = 0
    for entry in verdict.verdicts:
        if entry.finding_index in duplicated:
            continue
        if entry.finding_index not in allowed:
            unknown += 1
        elif len(entry.criteria) != n_questions:
            wrong_len += 1
        elif entry.overall == "uphold" and any(c.result == "fail" for c in entry.criteria):
            contradiction += 1
        else:
            kept[entry.finding_index] = entry
    notes = []
    if unknown:
        notes.append(f"{unknown} verdict(s) dropped: unknown finding_index")
    if wrong_len:
        notes.append(f"{wrong_len} verdict(s) dropped: criteria length is not {n_questions}")
    if duplicated:
        notes.append(f"{len(duplicated)} verdict index(es) dropped: duplicate finding_index")
    if contradiction:
        notes.append(f"{contradiction} verdict(s) dropped: uphold with a failed criterion")
    return kept, "; ".join(notes) or None


def _clip(text: str, limit: int = _FIELD_CLIP) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + " [truncated]"


def _was_clipped(f: Finding) -> bool:
    return (len(f.quote) > _FIELD_CLIP or len(f.claim) > _FIELD_CLIP
            or any(len(x) > _SMALL_CLIP for x in (f.file, f.severity_reason, ", ".join(f.symbols))))


def judge_message(findings: list[tuple[int, Finding]], questions: list[str]) -> str:
    """Deterministic judge input: finding data and rubric questions only, never who wrote them.
    Over-long fields are clipped so one finding cannot blow the message limit."""
    out = ["Judge each finding below against each question. Findings are numbered; use that "
           "number as finding_index."]
    if any(_was_clipped(f) for _, f in findings):
        out.append("Some text below was truncated; see [truncated] markers.")
    out.append("")
    for index, f in findings:
        symbols = _clip(", ".join(f.symbols), _SMALL_CLIP) if f.symbols else "(none)"
        out += [
            f"Finding {index}",
            f"file: {_clip(f.file, _SMALL_CLIP)}",
            f"lines: {f.line_start}-{f.line_end}",
            "quote:",
            _clip(f.quote),
            "claim:",
            _clip(f.claim),
            f"severity: {f.severity.value}",
            f"severity_reason: {_clip(f.severity_reason, _SMALL_CLIP) or '(none)'}",
            f"symbols: {symbols}",
            "",
        ]
    out.append(f"Questions (give exactly {len(questions)} criteria per finding, in this order):")
    out += [f"{i + 1}. {q}" for i, q in enumerate(questions)]
    out += ["", "Reply with only the verdict JSON."]
    return "\n".join(out)


def chunk_findings(findings: list[tuple[int, Finding]], questions: list[str],
                   limit: int = MESSAGE_LIMIT) -> list[list[tuple[int, Finding]]]:
    """Greedy split keeping each rendered judge message within limit. A finding that alone
    exceeds the limit still gets its own chunk (fields are clipped, so this needs huge questions)."""
    chunks: list[list[tuple[int, Finding]]] = []
    current: list[tuple[int, Finding]] = []
    for item in findings:
        if current and len(judge_message(current + [item], questions)) > limit:
            chunks.append(current)
            current = []
        current.append(item)
    if current:
        chunks.append(current)
    return chunks


REASON_AGREE = "judges agree"
REASON_SECOND_SETTLES = "second opinion settles"
REASON_NO_MATCH = "no two votes match"
REASON_SECOND_FAILED = "second opinion failed"
REASON_CRITICAL = "critical and not unanimous"
REASON_NO_PAIR = "no eligible judge pair"
REASON_NO_SECOND = "no eligible second opinion"

_OUTCOME = {"uphold": "upheld_by_judges", "reject": "rejected_by_judges"}


def assign_judges(writer_model: str, judges: list[WorkerSpec],
                  allow_same_provider: bool = False) -> tuple[WorkerSpec, WorkerSpec] | None:
    """First two judges, in roster order, whose model differs from the writer's, whose models
    differ from each other and whose providers differ from each other (unless allow_same_provider,
    which callers pass only for offline echo rosters); None if there is no such pair."""
    writer = normalise_model(writer_model)
    eligible = [j for j in judges if normalise_model(j.model) != writer]
    for i, first in enumerate(eligible):
        for second in eligible[i + 1:]:
            if normalise_model(first.model) == normalise_model(second.model):
                continue
            if allow_same_provider or first.provider != second.provider:
                return first, second
    return None


def pick_second_opinion(writer_model: str, pair: tuple[WorkerSpec, WorkerSpec],
                        pool: list[WorkerSpec]) -> WorkerSpec | None:
    """First entry of pool (judges, then workers, roster order) whose model is neither judge's
    nor the writer's; None if there is none."""
    banned = {normalise_model(writer_model)} | {normalise_model(j.model) for j in pair}
    for candidate in pool:
        if normalise_model(candidate.model) not in banned:
            return candidate
    return None


def _firm(vote: str | None) -> str | None:
    return vote if vote in _OUTCOME else None


def needs_second_opinion(severity: str, first: str | None, second: str | None) -> bool:
    """True unless both judges cast the same non-unsure overall (None counts as unsure).
    Severity does not change this: critical findings are only checked for unanimity in decide."""
    a = _firm(first)
    return a is None or a != _firm(second)


def decide(severity: str, first: str | None, second: str | None,
           third: str | None) -> tuple[str, str]:
    """(outcome, reason) for one judged finding; reasons are the REASON_* constants. Votes are
    overall values or None (failed/absent, equivalent to unsure). `third` is the second opinion;
    it is ignored when the first two judges agree, unless the finding is critical, where a
    differing third vote breaks unanimity."""
    critical = str(getattr(severity, "value", severity)).lower() == "critical"
    a, b, c = _firm(first), _firm(second), _firm(third)
    if a is not None and a == b:
        if critical and third is not None and c != a:
            return "disputed", REASON_CRITICAL
        return _OUTCOME[a], REASON_AGREE
    if third is None:
        return "disputed", REASON_SECOND_FAILED
    if c is None or c not in (a, b):
        return "disputed", REASON_NO_MATCH
    if critical:
        return "disputed", REASON_CRITICAL
    return _OUTCOME[c], REASON_SECOND_SETTLES
