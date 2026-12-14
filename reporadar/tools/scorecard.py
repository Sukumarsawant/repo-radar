"""scorecard: OpenSSF Scorecard result for a GitHub repository, when one is published."""
from __future__ import annotations

from ..http import Http


def scorecard(http: Http, slug: str) -> dict:
    resp = http.request("GET", f"https://api.securityscorecards.dev/projects/github.com/{slug}")
    if resp.status_code == 404:
        return {"repo": slug, "available": False, "score": None, "checks": {}}
    resp.raise_for_status()
    data = resp.json()
    checks = {c["name"]: c.get("score") for c in data.get("checks", [])}
    return {"repo": slug, "available": True, "score": data.get("score"), "date": data.get("date"), "checks": checks}
