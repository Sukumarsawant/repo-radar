"""Risk scoring with named, documented weights (see README "Scoring weights").

Package score is 0-100, higher is riskier. Every component is recorded so the
dashboard and report can show exactly why a package scored what it did.
"""
from __future__ import annotations

from typing import Optional

from .models import Dependency, PackageRisk, RepoMeta, Vuln

WEIGHTS = {
    "vuln_max_severity": 45.0,   # x (highest CVSS among matching advisories / 10)
    "vuln_extra_count": 3.0,     # per additional advisory, capped below
    "vuln_extra_cap": 15.0,
    "malicious": 100.0,          # package is listed in OSV's malicious-package feed
    "archived": 20.0,            # source repository is archived
    "stale_2y": 15.0,            # no commit for more than 730 days
    "stale_1y": 8.0,             # no commit for 366-730 days
    "low_bus_factor": 5.0,       # fewer than 3 contributors
    "scorecard": 1.5,            # x (10 - OpenSSF Scorecard score)
    "unpinned": 4.0,             # version range in the manifest, no lockfile
    "unresolved": 6.0,           # version could not be determined at all
    "unmaintained_notice": 15.0, # an advisory database marks the package unmaintained (RustSec "informational")
    "dev_multiplier": 0.5,       # dev / test-only dependencies count half (not malicious ones:
                                 # install scripts run on developer machines too)
}

REPO_WEIGHTS = {"max_package": 0.6, "mean_top5": 0.4, "repo_archived": 25.0, "repo_stale_2y": 15.0,
                "repo_deprecated": 25.0}

VULNERABLE_MIN_SEVERITY = 0.1  # any matching advisory counts for the "vulnerable" verdict
ABANDONED_DAYS = 730


def score_package(dep: Dependency, vulns: list[Vuln], meta: Optional[RepoMeta],
                  scorecard: Optional[float], meta_checked: bool,
                  notices: Optional[list] = None) -> tuple[float, dict, list[str]]:
    w = WEIGHTS
    comp: dict[str, float] = {}
    unknown: list[str] = []
    if vulns:
        top = max(v.severity for v in vulns)
        comp["vulns"] = w["vuln_max_severity"] * top / 10 + min(w["vuln_extra_cap"], w["vuln_extra_count"] * (len(vulns) - 1))
    if any(v.malicious for v in vulns):
        comp["malicious"] = w["malicious"]
    if notices:
        comp["unmaintained_notice"] = w["unmaintained_notice"]
    if meta is not None:
        if meta.archived:
            comp["archived"] = w["archived"]
        d = meta.days_since_push
        if d is not None and d > 730:
            comp["stale"] = w["stale_2y"]
        elif d is not None and d > 365:
            comp["stale"] = w["stale_1y"]
        if meta.contributors is not None and meta.contributors < 3:
            comp["bus_factor"] = w["low_bus_factor"]
    elif meta_checked:
        unknown.append("maintenance")
    if scorecard is not None:
        comp["scorecard"] = w["scorecard"] * (10 - scorecard)
    else:
        unknown.append("scorecard")
    if dep.version is None:
        comp["unresolved"] = w["unresolved"]
        unknown.append("version")
    elif not dep.pinned and dep.resolution != "lockfile":
        comp["unpinned"] = w["unpinned"]
    total = min(100.0, sum(comp.values()))
    if dep.scope == "dev" and "malicious" not in comp:
        total *= w["dev_multiplier"]
    return round(total, 2), comp, unknown


def score_repo(packages: list[PackageRisk], repo_meta: Optional[dict]) -> dict:
    scores = sorted((p.score for p in packages), reverse=True)
    top5 = scores[:5]
    base = (REPO_WEIGHTS["max_package"] * (scores[0] if scores else 0)
            + REPO_WEIGHTS["mean_top5"] * (sum(top5) / len(top5) if top5 else 0))
    extra = {}
    if repo_meta:
        if repo_meta.get("archived"):
            extra["repo_archived"] = REPO_WEIGHTS["repo_archived"]
        d = repo_meta.get("days_since_commit")
        if d is None:
            d = repo_meta.get("days_since_release")  # registry fallback when GitHub is unreachable
        if d is not None and d > ABANDONED_DAYS:
            extra["repo_stale"] = REPO_WEIGHTS["repo_stale_2y"]
        if repo_meta.get("deprecated"):
            extra["repo_deprecated"] = REPO_WEIGHTS["repo_deprecated"]
    score = min(100.0, base + sum(extra.values()))
    vulnerable = any(v.severity >= VULNERABLE_MIN_SEVERITY for p in packages for v in p.vulns)
    # Release age alone cannot tell a finished, stable library from an abandoned one, so without
    # commit data (GitHub unreachable) only an explicit registry deprecation makes the verdict 'abandoned'.
    abandoned = bool(repo_meta) and (bool(repo_meta.get("archived")) or bool(repo_meta.get("deprecated")) or
                                      (repo_meta.get("days_since_commit") or 0) > ABANDONED_DAYS)
    return {"score": round(score, 1), "components": {"packages": round(base, 2), **extra},
            "vulnerable": vulnerable, "abandoned": abandoned,
            "verdict": "abandoned" if abandoned else ("vulnerable" if vulnerable else "clean")}
