"""resolve_package: ask the package registry for versions, the latest release and the source repository."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Optional
from urllib.parse import quote

from ..http import Http, HttpError
from ..versions import is_prerelease, max_satisfying, parse_version

GITHUB_RE = re.compile(r"github\.com[/:]([\w.\-]+)/([\w.\-]+?)(?:\.git)?(?:[/#?].*)?$", re.I)


def github_slug(url: Optional[str]) -> Optional[str]:
    if not url or not isinstance(url, str):
        return None
    url = url.strip()
    m = GITHUB_RE.search(url)
    if m:
        return f"{m.group(1)}/{m.group(2)}"
    # npm shorthand: "owner/repo" or "github:owner/repo"
    m = re.fullmatch(r"(?:github:)?([\w.\-]+)/([\w.\-]+?)(?:\.git)?", url)
    return f"{m.group(1)}/{m.group(2)}" if m else None


def _latest(ecosystem: str, versions: list[str]) -> Optional[str]:
    best = best_v = None
    for v in versions:
        pv = parse_version(ecosystem, v)
        if pv is None or is_prerelease(ecosystem, pv):
            continue
        if best_v is None or best_v < pv:
            best, best_v = v, pv
    return best


def resolve_package(http: Http, ecosystem: str, name: str, spec: str = "") -> dict:
    """Return {"versions_known", "resolved", "latest", "source_repo"} from the registry."""
    if ecosystem == "PyPI":
        data = http.get_json(f"https://pypi.org/pypi/{quote(name)}/json")
        versions = [v for v, files in (data.get("releases") or {}).items()
                    if files and not all(f.get("yanked") for f in files)]
        info = data.get("info") or {}
        urls = list((info.get("project_urls") or {}).values()) + [info.get("home_page")]
        repo = next((s for s in (github_slug(u) for u in urls) if s), None)
        latest = info.get("version")
    elif ecosystem == "npm":
        enc = name.replace("/", "%2F")
        data = http.get_json(f"https://registry.npmjs.org/{enc}",
                             headers={"Accept": "application/vnd.npm.install-v1+json"})
        versions = list((data.get("versions") or {}).keys())
        latest = (data.get("dist-tags") or {}).get("latest")
        repo = None
        if latest:
            try:
                meta = http.get_json(f"https://registry.npmjs.org/{enc}/{quote(latest)}")
                r = meta.get("repository")
                repo = github_slug(r.get("url") if isinstance(r, dict) else r)
            except HttpError:
                repo = None
    elif ecosystem == "Go":
        mod = re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), name)
        resp = http.request("GET", f"https://proxy.golang.org/{mod}/@v/list")
        versions = [v.lstrip("v") for v in resp.text.split()] if resp.status_code == 200 else []
        latest = _latest("Go", versions)
        repo = github_slug(name) if name.startswith("github.com/") else None
        if repo:
            repo = "/".join(repo.split("/")[:2])
    elif ecosystem == "crates.io":
        data = http.get_json(f"https://crates.io/api/v1/crates/{quote(name)}")
        versions = [v["num"] for v in data.get("versions", []) if not v.get("yanked")]
        crate = data.get("crate") or {}
        latest = crate.get("max_stable_version") or crate.get("newest_version")
        repo = github_slug(crate.get("repository"))
    elif ecosystem == "Maven":
        g, a = name.split(":", 1)
        base = f"https://repo1.maven.org/maven2/{g.replace('.', '/')}/{a}"
        resp = http.request("GET", f"{base}/maven-metadata.xml")
        versions, latest, repo = [], None, None
        if resp.status_code == 200:
            root = ET.fromstring(resp.content)
            versions = [v.text for v in root.iter("version") if v.text]
            rel = root.find("./versioning/release")
            latest = rel.text if rel is not None else _latest("Maven", versions)
            if latest:
                pom = http.request("GET", f"{base}/{latest}/{a}-{latest}.pom")
                if pom.status_code == 200:
                    m = re.search(r"<scm>.*?<url>([^<]+)</url>", pom.text, re.S)
                    repo = github_slug(m.group(1)) if m else None
                    if not repo:
                        m = re.search(r"github\.com[/:][\w.\-]+/[\w.\-]+", pom.text)
                        repo = github_slug(m.group(0)) if m else None
    else:
        raise ValueError(f"unsupported ecosystem {ecosystem}")
    resolved = max_satisfying(ecosystem, spec, versions) if spec and ecosystem in ("PyPI", "npm", "crates.io") else None
    if ecosystem in ("PyPI", "npm") and not spec.strip():
        resolved = latest
    return {"ecosystem": ecosystem, "name": name, "latest": latest, "resolved": resolved,
            "versions_known": len(versions), "source_repo": repo}
