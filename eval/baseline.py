"""The naive baseline Repo Radar is compared against.

It reads the same manifests but does what a quick script would do: no lockfiles,
no version resolution, and an advisory counts if it names the package at all,
whatever version it affects. No maintenance signals, so it never says 'abandoned'.
"""
from __future__ import annotations

from reporadar.manifests.parsers import is_lockfile, parse_manifest
from reporadar.osv_mirror import Mirror


def naive_scan(files: dict[str, str], mirror: Mirror, fetch_ev: str = "E1", osv_ev: str = "B1") -> dict:
    deps = []
    for path, text in files.items():
        if is_lockfile(path):
            continue
        try:
            deps.extend(parse_manifest(path, text, {}))  # siblings withheld: no lockfile resolution
        except Exception:
            continue
    claims, flagged = [], 0
    for d in deps:
        recs = mirror.records_for(d.ecosystem, d.name)
        if recs:
            flagged += 1
            claims.append({"package": d.name, "ecosystem": d.ecosystem, "version": d.version or d.spec,
                           "advisory": recs[0]["id"], "evidence": [osv_ev]})
    return {"dependencies": len(deps), "flagged": flagged, "verdict": "vulnerable" if flagged else "clean",
            "claims": claims}
