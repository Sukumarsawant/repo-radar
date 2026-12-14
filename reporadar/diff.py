"""What changed between two scans of the same repository."""
from __future__ import annotations


def _index(result: dict) -> dict[str, dict]:
    return {f'{p["dependency"]["ecosystem"]}:{p["dependency"]["name"]}:{p["dependency"]["manifest"]}': p
            for p in result.get("packages", [])}


def diff_scans(old: dict, new: dict) -> dict:
    a, b = _index(old), _index(new)
    added = sorted(set(b) - set(a))
    removed = sorted(set(a) - set(b))
    changed, new_vulns, fixed_vulns = [], [], []
    for k in sorted(set(a) & set(b)):
        va, vb = a[k]["dependency"]["version"], b[k]["dependency"]["version"]
        if va != vb:
            changed.append({"package": k, "from": va, "to": vb})
        ida = {v["id"] for v in a[k]["vulns"]}
        idb = {v["id"] for v in b[k]["vulns"]}
        new_vulns += [{"package": k, "id": i} for i in sorted(idb - ida)]
        fixed_vulns += [{"package": k, "id": i} for i in sorted(ida - idb)]
    for k in added:
        new_vulns += [{"package": k, "id": v["id"]} for v in b[k]["vulns"]]
    return {
        "previous_scan_id": old.get("scan_id"),
        "score_before": old.get("repo_score", {}).get("score"),
        "score_after": new.get("repo_score", {}).get("score"),
        "added": added, "removed": removed, "version_changes": changed,
        "new_vulns": new_vulns, "resolved_vulns": fixed_vulns,
    }
