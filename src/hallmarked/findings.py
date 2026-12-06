"""Findings log: one JSON line per OpenMinion SDK call Hallmarked makes.

Each worker process writes its own file, so no cross-process locking is
needed; within a process, writes are serialised by a lock.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from typing import Any, Iterator

_SECRET_SUFFIXES = ("_API_KEY", "_TOKEN", "_SECRET")
_PATTERNS = (
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"),
)


def scrub(text: str) -> str:
    """Mask secrets (env secret values, bearer tokens, sk- keys) in text."""
    for name, value in os.environ.items():
        if name.upper().endswith(_SECRET_SUFFIXES) and len(value) >= 6:
            text = text.replace(value, "***")
    text = _PATTERNS[0].sub(lambda m: m.group(1) + "***", text)
    return _PATTERNS[1].sub("***", text)


def _openminion_version() -> str | None:
    try:
        return metadata.version("openminion")
    except metadata.PackageNotFoundError:
        return None


_VERSION = _openminion_version()


def note_workaround(record: dict[str, Any], reason: str) -> None:
    record["workaround"] = scrub(reason)


class FindingsLog:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    @contextlib.contextmanager
    def call(self, block: str, operation: str, provider: str,
             model: str) -> Iterator[dict[str, Any]]:
        record: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "block": block, "operation": operation,
            "provider": provider, "model": model,
            "openminion_version": _VERSION,
            "outcome": "ok", "exception_type": None, "message": None,
            "duration_ms": 0, "tokens": None, "run_id": None,
            "workaround": None,
        }
        start = time.perf_counter()
        try:
            yield record
        except BaseException as exc:
            record["outcome"] = "error"
            record["exception_type"] = type(exc).__name__
            record["message"] = str(exc)
            raise
        finally:
            record["duration_ms"] = int((time.perf_counter() - start) * 1000)
            if record["message"] is not None:
                record["message"] = scrub(str(record["message"]))
            self._append(record)

    def _append(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, ensure_ascii=False, default=str)
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
