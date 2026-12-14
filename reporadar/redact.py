"""Remove secrets before anything is written to a log or the database."""
from __future__ import annotations

import re
from typing import Any

_PATTERNS = [
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"sk-ant-[A-Za-z0-9\-_]{10,}"),
    re.compile(r"(?i)(bearer|token)\s+[A-Za-z0-9\-_.=]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
]
_SECRET_KEYS = {"authorization", "x-api-key", "token", "github_token", "api_key", "password", "secret"}

REDACTED = "[REDACTED]"


def redact_text(text: str) -> str:
    for pat in _PATTERNS:
        text = pat.sub(REDACTED, text)
    return text


def redact(value: Any) -> Any:
    """Recursively redact strings and any value stored under a secret-looking key."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if isinstance(k, str) and k.lower() in _SECRET_KEYS:
                out[k] = REDACTED
            else:
                out[k] = redact(v)
        return out
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value
