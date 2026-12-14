"""Tool registry: every tool call is logged (redacted) with an id the report cites as evidence."""
from __future__ import annotations

import itertools
import json
import logging
import time
from typing import Any, Callable, Optional

from ..redact import redact
from ..store import Store

log = logging.getLogger("reporadar.tools")


class ToolContext:
    """Holds the scan id, store and an in-memory copy of every call for this scan."""

    def __init__(self, store: Optional[Store], scan_id: Optional[int] = None, read_only: bool = True):
        self.store = store
        self.scan_id = scan_id
        self.read_only = read_only
        self.calls: dict[str, dict] = {}
        self._counter = itertools.count(1)

    def new_id(self) -> str:
        return f"E{next(self._counter)}"

    def call(self, tool: str, fn: Callable[..., Any], **args) -> tuple[str, Any]:
        """Run a tool, log it, and return (evidence_id, result). Errors are logged and re-raised."""
        cid = self.new_id()
        started = time.time()
        record = {"id": cid if self.scan_id is None else f"{cid}", "scan_id": self.scan_id, "tool": tool,
                  "args": redact(args), "started_at": started, "status": "ok"}
        try:
            result = fn(**args)
            record["result"] = redact(_jsonable(result))
            return cid, result
        except Exception as e:  # logged, then surfaced to the caller
            record["status"] = "error"
            record["error"] = redact(f"{type(e).__name__}: {e}")
            raise
        finally:
            record["duration_ms"] = round((time.time() - started) * 1000, 1)
            self.calls[cid] = record
            if self.store is not None:
                stored = dict(record)
                stored["id"] = f"{self.scan_id}:{cid}" if self.scan_id is not None else cid
                self.store.log_call(stored)
            log.info("tool=%s id=%s status=%s ms=%s", tool, cid, record["status"], record["duration_ms"])


def _jsonable(x: Any) -> Any:
    if hasattr(x, "to_dict"):
        return x.to_dict()
    if isinstance(x, (list, tuple)):
        return [_jsonable(i) for i in x]
    if isinstance(x, dict):
        return {str(k): _jsonable(v) for k, v in x.items()}
    try:
        json.dumps(x)
        return x
    except TypeError:
        return str(x)
