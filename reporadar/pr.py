"""Turn a finished scan into a PR proposal for one vulnerable, pinned dependency."""
from __future__ import annotations

from .tools.base import ToolContext
from .tools.fetch_manifest import fetch_manifest
from .tools.open_pr import propose_pr
from .versions import parse_version


def propose_from_scan(agent, scan_id: int, package: str) -> dict:
    scan = agent.store.get_scan(scan_id)
    if not scan or not scan.get("result"):
        raise ValueError(f"scan {scan_id} not found or not finished")
    res = scan["result"]
    if str(res.get("target", "")).startswith("local/") or res["repo"].startswith("local/"):
        raise ValueError("PRs can only be proposed for GitHub repositories")
    pkg = next((p for p in res["packages"] if p["dependency"]["name"] == package), None)
    if pkg is None:
        raise ValueError(f"{package} is not in scan {scan_id}")
    dep = pkg["dependency"]
    if not dep["pinned"]:
        raise ValueError(f"{package} is not pinned in {dep['manifest']}; only pinned versions are bumped")
    fixes = [v["fixed"] for v in pkg["vulns"] if v.get("fixed")]
    if not fixes:
        raise ValueError(f"no fixed version is published for {package}")
    target = max(fixes, key=lambda f: parse_version(dep["ecosystem"], f))
    ctx = ToolContext(agent.store, scan_id)
    ev, fetched = ctx.call("fetch_manifest", lambda **kw: fetch_manifest(agent.http, **kw),
                           target=res["target"], ref=res.get("ref"))
    text = fetched["files"][dep["manifest"]]
    evidence = sorted({v["evidence"] for v in pkg["vulns"]})
    return propose_pr(agent.store, res["repo"], dep["manifest"], dep["ecosystem"], dep["name"],
                      dep["version"], target, text, evidence)
