"""registry_release: release history of the package a repository publishes.

Used for repository-level maintenance signals when the GitHub API cannot be
reached. The agent only trusts the answer when the registry's own source-repository
field points back at the scanned repository.
"""
from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import quote

from ..http import Http, HttpError
from .github_meta import days_since
from .registry import github_slug


def own_package(files: dict[str, str]) -> Optional[tuple[str, str]]:
    """(ecosystem, name) of the package published from the repository root, if it declares one."""
    if "package.json" in files:
        try:
            pj = json.loads(files["package.json"])
            if pj.get("name") and not pj.get("private"):
                return "npm", pj["name"]
        except ValueError:
            pass
    if "Cargo.toml" in files:
        try:
            name = (tomllib.loads(files["Cargo.toml"]).get("package") or {}).get("name")
            if name:
                return "crates.io", name
        except tomllib.TOMLDecodeError:
            pass
    if "go.mod" in files:
        m = re.search(r"(?m)^module\s+(\S+)", files["go.mod"])
        if m:
            return "Go", m.group(1)
    if "pom.xml" in files:
        try:
            root = ET.fromstring(files["pom.xml"])
            ns = {"m": root.tag.split("}")[0].strip("{")} if root.tag.startswith("{") else {}
            find = (lambda t: root.find(f"m:{t}", ns)) if ns else (lambda t: root.find(t))
            g, a = find("groupId"), find("artifactId")
            if g is None:
                parent = root.find("m:parent/m:groupId", ns) if ns else root.find("parent/groupId")
                g = parent
            if g is not None and a is not None and g.text and a.text:
                return "Maven", f"{g.text.strip()}:{a.text.strip()}"
        except ET.ParseError:
            pass
    return None


def registry_release(http: Http, ecosystem: str, name: str) -> dict:
    latest = released = repo = None
    deprecated = False
    if ecosystem == "npm":
        data = http.get_json(f"https://registry.npmjs.org/{name.replace('/', '%2F')}")
        latest = (data.get("dist-tags") or {}).get("latest")
        released = (data.get("time") or {}).get(latest) if latest else None
        doc = (data.get("versions") or {}).get(latest) or {}
        deprecated = bool(doc.get("deprecated"))
        r = doc.get("repository") or data.get("repository")
        repo = github_slug(r.get("url") if isinstance(r, dict) else r)
    elif ecosystem == "PyPI":
        data = http.get_json(f"https://pypi.org/pypi/{quote(name)}/json")
        info = data.get("info") or {}
        latest = info.get("version")
        files = (data.get("releases") or {}).get(latest) or []
        released = max((f.get("upload_time_iso_8601") for f in files if f.get("upload_time_iso_8601")), default=None)
        urls = list((info.get("project_urls") or {}).values()) + [info.get("home_page")]
        repo = next((s for s in (github_slug(u) for u in urls) if s), None)
    elif ecosystem == "Go":
        mod = re.sub(r"[A-Z]", lambda m: "!" + m.group(0).lower(), name)
        info = http.get_json(f"https://proxy.golang.org/{mod}/@latest")
        latest, released = info.get("Version", "").lstrip("v") or None, info.get("Time")
        if latest:
            gm = http.request("GET", f"https://proxy.golang.org/{mod}/@v/v{latest}.mod")
            deprecated = gm.status_code == 200 and bool(re.search(r"(?m)^//\s*Deprecated:", gm.text))
        repo = "/".join(name.split("/")[1:3]) if name.startswith("github.com/") else None
    elif ecosystem == "crates.io":
        data = http.get_json(f"https://crates.io/api/v1/crates/{quote(name)}")
        crate = data.get("crate") or {}
        latest = crate.get("max_stable_version") or crate.get("newest_version")
        released = next((v.get("created_at") for v in data.get("versions", []) if v.get("num") == latest), None)
        repo = github_slug(crate.get("repository"))
    elif ecosystem == "Maven":
        g, a = name.split(":", 1)
        resp = http.request("GET", f"https://repo1.maven.org/maven2/{g.replace('.', '/')}/{a}/maven-metadata.xml")
        if resp.status_code != 200:
            raise HttpError(resp.status_code, "maven-metadata.xml")
        root = ET.fromstring(resp.content)
        rel = root.find("./versioning/release")
        latest = rel.text if rel is not None else None
        lu = root.find("./versioning/lastUpdated")
        if lu is not None and lu.text and len(lu.text) >= 8:
            released = datetime.strptime(lu.text[:8], "%Y%m%d").replace(tzinfo=timezone.utc).isoformat()
    else:
        raise ValueError(f"unsupported ecosystem {ecosystem}")
    return {"ecosystem": ecosystem, "package": name, "latest": latest, "released": released,
            "days_since_release": days_since(released), "deprecated": deprecated, "source_repo": repo}
