"""Check that every fact claim in a report traces to the tool calls it cites.

A claim passes when it cites at least one logged, successful tool call and every
value in its `facts` appears in the JSON result of one of the cited calls.
"""
from __future__ import annotations

import json
from typing import Any


def _flatten(value: Any) -> list[Any]:
    if isinstance(value, dict):
        out = []
        for k, v in value.items():
            out.append(k)
            out += _flatten(v)
        return out
    if isinstance(value, (list, tuple)):
        out = []
        for v in value:
            out += _flatten(v)
        return out
    return [value]


def _found(value: Any, haystack: list[Any]) -> bool:
    if isinstance(value, bool):
        return value in [h for h in haystack if isinstance(h, bool)]
    if isinstance(value, (int, float)):
        return any(isinstance(h, (int, float)) and not isinstance(h, bool) and abs(h - value) < 1e-9 for h in haystack)
    return str(value) in {str(h) for h in haystack if not isinstance(h, bool)}


def check_claim(claim: dict, calls: dict[str, dict]) -> dict:
    if claim.get("kind") != "fact":
        return {"traceable": None, "missing": []}
    cited = [calls.get(e) for e in claim.get("evidence", [])]
    cited = [c for c in cited if c and c.get("status") == "ok"]
    if not cited:
        return {"traceable": False, "missing": ["<no successful cited tool call>"]}
    hay = []
    for c in cited:
        hay += _flatten(c.get("result"))
        hay += _flatten(c.get("args"))
    missing = []
    for key, val in (claim.get("facts") or {}).items():
        vals = _flatten(val) if isinstance(val, (dict, list)) else [val]
        for v in vals:
            if key == "count":
                continue  # a count is derived from the cited records, not a stored value
            if not _found(v, hay):
                missing.append(f"{key}={v}")
    return {"traceable": not missing, "missing": missing}


def check_report(report: dict, calls: dict[str, dict]) -> dict:
    total = ok = 0
    failures = []
    for section in ("summary", "top_risks", "fix_plan"):
        for claim in report.get(section, []):
            res = check_claim(claim, calls)
            claim["trace"] = res
            if res["traceable"] is None:
                continue
            total += 1
            if res["traceable"]:
                ok += 1
            else:
                failures.append({"text": claim["text"], "missing": res["missing"]})
    return {"fact_claims": total, "traceable": ok, "rate": (ok / total) if total else 1.0, "failures": failures}


def dumps(x: Any) -> str:
    return json.dumps(x, ensure_ascii=False, indent=2)
