"""github_meta: maintenance signals for a GitHub repository."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional

from ..http import Http


def days_since(iso: Optional[str], now: Optional[datetime] = None) -> Optional[int]:
    if not iso:
        return None
    dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    now = now or datetime.now(timezone.utc)
    return max(0, (now - dt).days)


def _count_from_link(link: str) -> Optional[int]:
    m = re.search(r'[?&]page=(\d+)>;\s*rel="last"', link or "")
    return int(m.group(1)) if m else None


def github_meta(http: Http, slug: str) -> dict:
    """slug 'owner/repo' -> archived flag, last push, last commit, contributors, open issues, stars."""
    info = http.get_json(f"https://api.github.com/repos/{slug}")
    full = info.get("full_name", slug)
    branch = info.get("default_branch")
    last_commit = None
    resp = http.request("GET", f"https://api.github.com/repos/{full}/commits?per_page=1&sha={branch}")
    if resp.status_code == 200 and resp.json():
        c = resp.json()[0]
        last_commit = ((c.get("commit") or {}).get("committer") or {}).get("date")
    contributors = None
    resp = http.request("GET", f"https://api.github.com/repos/{full}/contributors?per_page=1&anon=1")
    if resp.status_code == 200:
        contributors = _count_from_link(resp.headers.get("link", "")) or len(resp.json() or [])
    return {
        "full_name": full,
        "archived": bool(info.get("archived")),
        "pushed_at": info.get("pushed_at"),
        "last_commit": last_commit,
        "days_since_commit": days_since(last_commit or info.get("pushed_at")),
        "open_issues": info.get("open_issues_count"),
        "contributors": contributors,
        "stars": info.get("stargazers_count"),
    }
