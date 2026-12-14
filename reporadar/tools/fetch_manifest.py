"""fetch_manifest: list a repository's manifests and lockfiles and return their text.

Reads public GitHub repositories through the REST API (no clone), or a local
directory (used by tests and offline demos). When the REST API cannot be reached
(no network route, or the unauthenticated rate limit is spent), it falls back to
raw.githubusercontent.com and reads root-level manifests only; the result says so
in `via` and `notes`, and repository metadata is then unknown rather than guessed.
"""
from __future__ import annotations

import base64
import re
from pathlib import Path, PurePosixPath
from typing import Optional
from urllib.parse import quote

from ..http import Http, HttpError
from ..manifests.parsers import is_lockfile, is_manifest

SKIP_DIRS = re.compile(r"(^|/)(node_modules|vendor|third_party|test|tests|testdata|fixtures?|examples?|docs?|"
                       r"samples?|benchmarks?|\.github|e2e)(/|$)", re.I)
MAX_DEPTH = 2  # root plus up to two directory levels


def parse_repo_url(url: str) -> tuple[str, str]:
    """'https://github.com/owner/repo(.git)' or 'owner/repo' -> (owner, repo)."""
    url = url.strip().rstrip("/")
    m = re.match(r"^(?:https?://)?(?:www\.)?github\.com/([\w.\-]+)/([\w.\-]+?)(?:\.git)?(?:/.*)?$", url)
    if not m:
        m = re.match(r"^([\w.\-]+)/([\w.\-]+)$", url)
    if not m:
        raise ValueError(f"not a GitHub repository URL: {url}")
    return m.group(1), m.group(2)


def _wanted(path: str) -> bool:
    if path.count("/") > MAX_DEPTH or SKIP_DIRS.search(path):
        return False
    return is_manifest(path) or is_lockfile(path)


ROOT_FILES = ["requirements.txt", "requirements-dev.txt", "package.json", "package-lock.json", "yarn.lock",
              "go.mod", "Cargo.toml", "Cargo.lock", "pom.xml"]


def fetch_raw(http: Http, owner: str, repo: str, ref: Optional[str] = None) -> dict:
    """Fallback without the REST API: probe the root-level manifest names on raw.githubusercontent.com."""
    ref = ref or "HEAD"
    files = {}
    for name in ROOT_FILES:
        resp = http.request("GET", f"https://raw.githubusercontent.com/{owner}/{repo}/{quote(ref, safe='')}/{name}")
        if resp.status_code == 200:
            files[name] = resp.text
    if not any(is_manifest(f) for f in files):
        raise ValueError(f"no supported manifest found at the root of {owner}/{repo}")
    return {"repo": f"{owner}/{repo}", "ref": ref, "archived": None, "pushed_at": None, "default_branch": None,
            "files": files, "truncated_tree": False, "via": "raw",
            "notes": "GitHub REST API unreachable; read root-level manifests from raw.githubusercontent.com"}


def fetch_github(http: Http, repo_url: str, ref: Optional[str] = None, max_manifests: int = 12) -> dict:
    owner, repo = parse_repo_url(repo_url)
    try:
        info = http.get_json(f"https://api.github.com/repos/{owner}/{repo}")
    except HttpError as e:
        if e.status in (0, 401, 403, 404, 429):
            return fetch_raw(http, owner, repo, ref)
        raise
    ref = ref or info["default_branch"]
    tree = http.get_json(f"https://api.github.com/repos/{owner}/{repo}/git/trees/{quote(ref, safe='')}?recursive=1")
    paths = sorted((t["path"] for t in tree.get("tree", []) if t.get("type") == "blob" and _wanted(t["path"])),
                   key=lambda p: (p.count("/"), p))
    manifests = [p for p in paths if is_manifest(p)][:max_manifests]
    dirs = {str(PurePosixPath(p).parent) for p in manifests}
    locks = [p for p in paths if is_lockfile(p) and str(PurePosixPath(p).parent) in dirs]
    files = {}
    for p in manifests + locks:
        try:
            blob = http.get_json(f"https://api.github.com/repos/{owner}/{repo}/contents/{quote(p)}?ref={quote(ref, safe='')}")
        except HttpError:
            continue
        if blob.get("encoding") == "base64" and blob.get("content"):
            files[p] = base64.b64decode(blob["content"]).decode("utf-8", "replace")
        elif blob.get("download_url") is None and blob.get("git_url"):
            raw = http.get_json(blob["git_url"])  # files over 1 MB come back without inline content
            files[p] = base64.b64decode(raw.get("content", "")).decode("utf-8", "replace")
    return {
        "repo": f"{owner}/{repo}",
        "ref": ref,
        "archived": bool(info.get("archived")),
        "pushed_at": info.get("pushed_at"),
        "default_branch": info.get("default_branch"),
        "files": files,
        "truncated_tree": bool(tree.get("truncated")),
        "via": "api",
    }


def fetch_local(path: str, max_manifests: int = 12) -> dict:
    root = Path(path)
    if not root.is_dir():
        raise ValueError(f"not a directory: {path}")
    rels = sorted((str(p.relative_to(root).as_posix()) for p in root.rglob("*") if p.is_file()),
                  key=lambda p: (p.count("/"), p))
    rels = [r for r in rels if _wanted(r)]
    manifests = [r for r in rels if is_manifest(r)][:max_manifests]
    dirs = {str(PurePosixPath(p).parent) for p in manifests}
    locks = [r for r in rels if is_lockfile(r) and str(PurePosixPath(r).parent) in dirs]
    files = {r: (root / r).read_text("utf-8", "replace") for r in manifests + locks}
    return {"repo": f"local/{root.name}", "ref": None, "archived": False, "pushed_at": None,
            "default_branch": None, "files": files, "truncated_tree": False, "via": "local"}


def fetch_manifest(http: Http, target: str, ref: Optional[str] = None, max_manifests: int = 12) -> dict:
    if Path(target).is_dir():
        return fetch_local(target, max_manifests)
    return fetch_github(http, target, ref, max_manifests)
