"""osv_query: known vulnerabilities for (ecosystem, package, version), batched.

Two backends with the same output: the live api.osv.dev batch API, or the local
mirror of OSV's official export (see osv_mirror.py). Only records whose affected
ranges include the exact resolved version are returned.
"""
from __future__ import annotations

from typing import Optional

from ..cvss import severity_of
from ..http import Http
from ..osv_mirror import Mirror, norm_name
from ..versions import osv_affected, osv_fixed_versions, smallest_fix_above

BATCH = 500


def _match(ecosystem: str, name: str, version: str, rec: dict) -> Optional[dict]:
    target = norm_name(ecosystem, name)
    hit = None
    informational = None
    fixes = []
    for aff in rec.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem", "").split(":")[0] != ecosystem or norm_name(ecosystem, pkg.get("name", "")) != target:
            continue
        if osv_affected(ecosystem, version, aff):
            hit = aff
            fixes += osv_fixed_versions(ecosystem, aff)
            informational = informational or (aff.get("database_specific") or {}).get("informational")
    if hit is None:
        return None
    score, label = severity_of(rec)
    return {
        "id": rec["id"],
        "aliases": sorted(set(rec.get("aliases") or [])),
        "summary": (rec.get("summary") or (rec.get("details") or "")[:160]).strip(),
        "severity": score,
        "severity_label": label,
        "fixed": smallest_fix_above(ecosystem, version, fixes),
        "malicious": rec["id"].startswith("MAL-"),
        "informational": informational,  # RustSec notices such as "unmaintained" are not vulnerabilities
    }


def _dedupe(found: list[dict]) -> list[dict]:
    """Collapse GHSA/PYSEC/CVE duplicates of one issue, keeping the most severe record."""
    out: list[dict] = []
    for v in sorted(found, key=lambda x: (-x["severity"], x["id"])):
        ids = {v["id"], *v["aliases"]}
        if any(ids & {o["id"], *o["aliases"]} for o in out):
            continue
        out.append(v)
    return out


def query_mirror(mirror: Mirror, queries: list[dict]) -> list[list[dict]]:
    results = []
    for q in queries:
        found = [m for rec in mirror.records_for(q["ecosystem"], q["name"])
                 if (m := _match(q["ecosystem"], q["name"], q["version"], rec))]
        results.append(_dedupe(found))
    return results


def query_api(http: Http, queries: list[dict]) -> list[list[dict]]:
    results: list[list[dict]] = []
    for i in range(0, len(queries), BATCH):
        chunk = queries[i:i + BATCH]
        body = {"queries": [{"package": {"ecosystem": q["ecosystem"], "name": q["name"]}, "version": q["version"]}
                            for q in chunk]}
        resp = http.post_json("https://api.osv.dev/v1/querybatch", body)
        for q, r in zip(chunk, resp.get("results", [])):
            found = []
            for v in r.get("vulns") or []:
                rec = http.get_json(f"https://api.osv.dev/v1/vulns/{v['id']}")
                m = _match(q["ecosystem"], q["name"], q["version"], rec)
                if m:
                    found.append(m)
            results.append(_dedupe(found))
    return results


def osv_query(queries: list[dict], http: Optional[Http] = None, mirror: Optional[Mirror] = None) -> dict:
    """queries: [{"ecosystem", "name", "version"}] -> {"backend", "results": [[vuln...] per query]}."""
    if mirror is not None:
        return {"backend": "osv-mirror", "results": query_mirror(mirror, queries)}
    if http is None:
        raise ValueError("osv_query needs an Http client or a mirror")
    return {"backend": "api.osv.dev", "results": query_api(http, queries)}
