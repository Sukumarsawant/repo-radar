"""SQLite memory: scans, per-package results, tool-call log, HTTP cache, PR proposals."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Optional

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  repo TEXT NOT NULL,
  ref TEXT,
  started_at REAL NOT NULL,
  finished_at REAL,
  status TEXT NOT NULL,
  result_json TEXT
);
CREATE INDEX IF NOT EXISTS scans_repo ON scans(repo, id);
CREATE TABLE IF NOT EXISTS tool_calls (
  id TEXT PRIMARY KEY,
  scan_id INTEGER,
  tool TEXT NOT NULL,
  args_json TEXT NOT NULL,
  status TEXT NOT NULL,
  started_at REAL NOT NULL,
  duration_ms REAL,
  result_json TEXT,
  error TEXT
);
CREATE INDEX IF NOT EXISTS tool_calls_scan ON tool_calls(scan_id);
CREATE TABLE IF NOT EXISTS http_cache (
  url TEXT PRIMARY KEY,
  status INTEGER NOT NULL,
  body BLOB,
  headers_json TEXT,
  fetched_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS pr_proposals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  repo TEXT NOT NULL,
  created_at REAL NOT NULL,
  status TEXT NOT NULL,
  proposal_json TEXT NOT NULL,
  approved_at REAL,
  result_json TEXT
);
"""


class Store:
    def __init__(self, path: Path | str):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur

    def query(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._conn.execute(sql, params).fetchall())

    # ---- scans
    def start_scan(self, repo: str, ref: Optional[str]) -> int:
        cur = self.execute("INSERT INTO scans(repo, ref, started_at, status) VALUES (?,?,?,?)",
                           (repo, ref, time.time(), "running"))
        return int(cur.lastrowid)

    def finish_scan(self, scan_id: int, status: str, result: Any) -> None:
        self.execute("UPDATE scans SET finished_at=?, status=?, result_json=? WHERE id=?",
                     (time.time(), status, json.dumps(result), scan_id))

    def get_scan(self, scan_id: int) -> Optional[dict]:
        rows = self.query("SELECT * FROM scans WHERE id=?", (scan_id,))
        return _scan_row(rows[0]) if rows else None

    def previous_scan(self, repo: str, before_id: int) -> Optional[dict]:
        rows = self.query("SELECT * FROM scans WHERE repo=? AND id<? AND status='done' ORDER BY id DESC LIMIT 1",
                          (repo, before_id))
        return _scan_row(rows[0]) if rows else None

    def scans_for(self, repo: str) -> list[dict]:
        return [_scan_row(r, with_result=False) for r in
                self.query("SELECT * FROM scans WHERE repo=? ORDER BY id DESC", (repo,))]

    # ---- tool calls
    def log_call(self, call: dict) -> None:
        self.execute(
            "INSERT OR REPLACE INTO tool_calls(id, scan_id, tool, args_json, status, started_at, duration_ms, result_json, error)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (call["id"], call.get("scan_id"), call["tool"], json.dumps(call["args"]), call["status"],
             call["started_at"], call.get("duration_ms"), json.dumps(call.get("result")), call.get("error")))

    def calls_for(self, scan_id: int) -> list[dict]:
        out = []
        for r in self.query("SELECT * FROM tool_calls WHERE scan_id=? ORDER BY started_at", (scan_id,)):
            out.append({"id": r["id"], "tool": r["tool"], "args": json.loads(r["args_json"]),
                        "status": r["status"], "duration_ms": r["duration_ms"],
                        "result": json.loads(r["result_json"]) if r["result_json"] else None,
                        "error": r["error"]})
        return out

    # ---- http cache
    def cache_get(self, url: str, max_age: float) -> Optional[tuple[int, bytes, dict]]:
        rows = self.query("SELECT * FROM http_cache WHERE url=?", (url,))
        if not rows or time.time() - rows[0]["fetched_at"] > max_age:
            return None
        r = rows[0]
        return r["status"], r["body"], json.loads(r["headers_json"] or "{}")

    def cache_put(self, url: str, status: int, body: bytes, headers: dict) -> None:
        self.execute("INSERT OR REPLACE INTO http_cache(url, status, body, headers_json, fetched_at) VALUES (?,?,?,?,?)",
                     (url, status, body, json.dumps(headers), time.time()))

    # ---- PR proposals
    def add_proposal(self, repo: str, proposal: dict) -> int:
        cur = self.execute("INSERT INTO pr_proposals(repo, created_at, status, proposal_json) VALUES (?,?,?,?)",
                           (repo, time.time(), "pending", json.dumps(proposal)))
        return int(cur.lastrowid)

    def get_proposal(self, pid: int) -> Optional[dict]:
        rows = self.query("SELECT * FROM pr_proposals WHERE id=?", (pid,))
        if not rows:
            return None
        r = rows[0]
        return {"id": r["id"], "repo": r["repo"], "status": r["status"],
                "proposal": json.loads(r["proposal_json"]),
                "result": json.loads(r["result_json"]) if r["result_json"] else None}

    def set_proposal(self, pid: int, status: str, result: Any = None) -> None:
        self.execute("UPDATE pr_proposals SET status=?, approved_at=?, result_json=? WHERE id=?",
                     (status, time.time(), json.dumps(result) if result is not None else None, pid))


def _scan_row(r: sqlite3.Row, with_result: bool = True) -> dict:
    d = {"id": r["id"], "repo": r["repo"], "ref": r["ref"], "started_at": r["started_at"],
         "finished_at": r["finished_at"], "status": r["status"]}
    if with_result:
        d["result"] = json.loads(r["result_json"]) if r["result_json"] else None
    return d
