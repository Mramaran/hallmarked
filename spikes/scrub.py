"""Mask secrets in text before it is recorded in spike results."""
import os
import re

_SECRET_SUFFIXES = ("_API_KEY", "_TOKEN", "_SECRET")
_PATTERNS = (
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"),
)


def scrub(text: str) -> str:
    for name, value in os.environ.items():
        if name.upper().endswith(_SECRET_SUFFIXES) and len(value) >= 6:
            text = text.replace(value, "***")
    text = _PATTERNS[0].sub(lambda m: m.group(1) + "***", text)
    return _PATTERNS[1].sub("***", text)


if __name__ == "__main__":
    import sys
    sys.stdout.write(scrub(sys.stdin.read()))
