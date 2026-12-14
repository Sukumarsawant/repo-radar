"""The scan agent: a fixed plan over explicit, logged tools.

plan: fetch_manifest -> parse_manifests -> resolve_package (per dependency)
      -> osv_query (one batch) -> github_meta + scorecard (per source repo)
      -> score -> SBOM -> report (English and Marathi) -> trace check -> diff with last scan

The agent is read-only. The only write tool, open_pr, is never called here; it
runs only from an approved proposal (see tools/open_pr.py).
"""
from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path, PurePosixPath
from typing import Optional

from .config import Settings
from .diff import diff_scans
from .http import Http, HttpError
from .manifests.parsers import is_lockfile, parse_manifest
from .models import Dependency, PackageRisk, RepoMeta, Vuln
from .osv_mirror import Mirror
from .report import build_report
from .sbom import build_sbom
from .scoring import WEIGHTS, REPO_WEIGHTS, score_package, score_repo
from .store import Store
from .tools.base import ToolContext
from .tools.fetch_manifest import fetch_manifest
from .tools.github_meta import github_meta
from .tools.osv_query import osv_query
from .tools.registry import resolve_package
from .tools.registry_release import own_package, registry_release
from .tools.scorecard import scorecard
from .trace import check_report

log = logging.getLogger("reporadar.agent")
WORKERS = 8


class Agent:
    def __init__(self, settings: Optional[Settings] = None, store: Optional[Store] = None,
                 http: Optional[Http] = None, mirror: Optional[Mirror] = None):
        self.s = settings or Settings()
        self.s.ensure_dirs()
        self.store = store or Store(self.s.db_path)
        self.http = http or Http(self.store, self.s.github_token)
        if mirror is None and self.s.osv_mode == "mirror":
            mirror = Mirror(self.s.osv_mirror_path)
        self.mirror = mirror

    # ------------------------------------------------------------------ scan
    @staticmethod
    def repo_key(target: str) -> str:
        if Path(target).is_dir():
            return f"local/{Path(target).resolve().name}"
        try:
            from .tools.fetch_manifest import parse_repo_url
            o, r = parse_repo_url(target)
            return f"{o}/{r}"
        except ValueError:
            return target

    def start(self, target: str, ref: Optional[str] = None) -> int:
        return self.store.start_scan(self.repo_key(target), ref)

    def scan(self, target: str, ref: Optional[str] = None, maintenance: bool = True,
             scan_id: Optional[int] = None) -> dict:
        started = time.time()
        repo_key = self.repo_key(target)
        scan_id = scan_id or self.store.start_scan(repo_key, ref)
        ctx = ToolContext(self.store, scan_id)
        errors: list[str] = []
        try:
            result = self._scan(ctx, target, ref, maintenance, errors)
            result.update({"scan_id": scan_id, "errors": errors, "duration_s": round(time.time() - started, 2)})
            prev = self.store.previous_scan(result["repo"], scan_id) or self.store.previous_scan(repo_key, scan_id)
            result["diff"] = diff_scans(prev["result"], result) if prev and prev.get("result") else None
            result["tool_calls"] = list(ctx.calls.values())
            self.store.execute("UPDATE scans SET repo=? WHERE id=?", (result["repo"], scan_id))
            self.store.finish_scan(scan_id, "done", result)
            return result
        except Exception as e:
            self.store.finish_scan(scan_id, "error", {"error": f"{type(e).__name__}: {e}",
                                                      "tool_calls": list(ctx.calls.values())})
            raise

    def _scan(self, ctx: ToolContext, target: str, ref: Optional[str], maintenance: bool, errors: list[str]) -> dict:
        # 1. fetch manifests
        ev_fetch, fetched = ctx.call("fetch_manifest", partial(fetch_manifest, self.http),
                                     target=target, ref=ref, max_manifests=self.s.max_manifests)
        repo = fetched["repo"]
        files: dict[str, str] = fetched["files"]

        # 2. parse
        def parse(paths: list[str]) -> list[dict]:
            out = []
            for p in paths:
                if is_lockfile(p):
                    continue
                d = str(PurePosixPath(p).parent)
                sib = {PurePosixPath(q).name: files[q] for q in files
                       if is_lockfile(q) and str(PurePosixPath(q).parent) == d}
                for dep in parse_manifest(p, files[p], sib):
                    if dep.scope == "dev" and not self.s.include_dev:
                        continue
                    out.append(dep.to_dict())
            return out

        ev_parse, parsed = ctx.call("parse_manifests", parse, paths=sorted(files))
        deps = []
        for d in parsed:
            d.pop("purl", None)
            dep = Dependency(**d)
            dep.evidence = [ev_parse]
            deps.append(dep)

        # 3. resolve versions / latest / source repo through the registries
        resolved: dict[str, tuple[str, dict]] = {}
        need = {(d.ecosystem, d.name, d.spec) for d in deps if d.version is None or maintenance}

        def do_resolve(key):
            eco, name, spec = key
            try:
                return key, ctx.call("resolve_package", partial(resolve_package, self.http),
                                     ecosystem=eco, name=name, spec=spec)
            except Exception as e:
                errors.append(f"resolve_package {eco}:{name}: {e}")
                return key, None

        with ThreadPoolExecutor(WORKERS) as pool:
            for key, res in pool.map(do_resolve, sorted(need)):
                if res:
                    resolved[f"{key[0]}:{key[1]}:{key[2]}"] = res
        for dep in deps:
            hit = resolved.get(f"{dep.ecosystem}:{dep.name}:{dep.spec}")
            if hit and dep.version is None and hit[1].get("resolved"):
                dep.version = hit[1]["resolved"]
                dep.resolution = "registry"
                dep.evidence.append(hit[0])

        # 4. vulnerabilities, one batch
        queryable = [d for d in deps if d.version]
        vulns_by_dep: dict[int, list[Vuln]] = {}
        if queryable:
            queries = [{"ecosystem": d.ecosystem, "name": d.name, "version": d.version} for d in queryable]
            fn = partial(osv_query, http=self.http, mirror=self.mirror)
            ev_osv, osv = ctx.call("osv_query", fn, queries=queries)
            for d, found in zip(queryable, osv["results"]):
                vulns_by_dep[id(d)] = [Vuln(evidence=ev_osv, **v) for v in found]
        notices_by_dep: dict[int, list[Vuln]] = {}
        for key, vs in list(vulns_by_dep.items()):
            notices_by_dep[key] = [v for v in vs if v.informational in ("unmaintained", "notice")]
            vulns_by_dep[key] = [v for v in vs if v.informational not in ("unmaintained", "notice")]

        # 5. maintenance signals
        repo_meta, repo_ev = None, None
        gh_down = {"flag": False}  # stop calling GitHub once it is clearly unreachable (not rate limited)

        def gh_failed(e: Exception) -> None:
            if isinstance(e, HttpError) and e.status in (0, 401, 403) and "rate limit" not in (e.body or "").lower():
                gh_down["flag"] = True

        if not Path(target).is_dir() and maintenance:
            try:
                repo_ev, repo_meta = ctx.call("github_meta", partial(github_meta, self.http), slug=repo)
            except Exception as e:
                errors.append(f"github_meta {repo}: {e}")
                gh_failed(e)
        if repo_meta is not None:
            repo_meta = {**repo_meta, "source": "github"}
        elif maintenance and fetched.get("via") in ("api", "raw"):
            own = own_package(files)
            if own:
                try:
                    ev, rel = ctx.call("registry_release", partial(registry_release, self.http),
                                       ecosystem=own[0], name=own[1])
                    if (rel.get("source_repo") or "").lower() == repo.lower():
                        repo_ev = ev
                        repo_meta = {"source": "registry", "package": own[1], "archived": None,
                                     "deprecated": rel["deprecated"], "days_since_release": rel["days_since_release"],
                                     "days_since_commit": None, "latest": rel["latest"]}
                    else:
                        errors.append(f"registry_release: {own[1]} points to {rel.get('source_repo')}, not {repo}; ignored")
                except Exception as e:
                    errors.append(f"registry_release {own[1]}: {e}")
        metas: dict[str, tuple[str, dict]] = {}
        cards: dict[str, tuple[str, dict]] = {}
        slugs = sorted({h[1]["source_repo"] for h in resolved.values() if h[1].get("source_repo")}) if maintenance else []

        def do_meta(slug):
            out = [slug, None, None]
            if gh_down["flag"]:
                return out
            try:
                out[1] = ctx.call("github_meta", partial(github_meta, self.http), slug=slug)
            except Exception as e:
                errors.append(f"github_meta {slug}: {e}")
                gh_failed(e)
            if self.s.scorecard_enabled:
                try:
                    out[2] = ctx.call("scorecard", partial(scorecard, self.http), slug=slug)
                except Exception as e:
                    errors.append(f"scorecard {slug}: {e}")
            return out

        if gh_down["flag"] and slugs:
            errors.append(f"github_meta skipped for {len(slugs)} source repositories: GitHub API unreachable")
        with ThreadPoolExecutor(WORKERS) as pool:
            for slug, m, c in pool.map(do_meta, slugs):
                if m:
                    metas[slug] = m
                if c:
                    cards[slug] = c

        # 6. score
        packages: list[PackageRisk] = []
        for dep in deps:
            hit = resolved.get(f"{dep.ecosystem}:{dep.name}:{dep.spec}")
            info = hit[1] if hit else {}
            slug = info.get("source_repo")
            meta = None
            if slug and slug in metas:
                ev, m = metas[slug]
                meta = RepoMeta(full_name=m["full_name"], archived=m["archived"], pushed_at=m["pushed_at"],
                                days_since_push=m["days_since_commit"], open_issues=m["open_issues"],
                                contributors=m["contributors"], stars=m["stars"], evidence=ev)
            sc, sc_ev = None, ""
            if slug and slug in cards and cards[slug][1].get("available"):
                sc_ev, sc = cards[slug][0], cards[slug][1]["score"]
            vulns = vulns_by_dep.get(id(dep), [])
            notices = notices_by_dep.get(id(dep), [])
            score, comp, unknown = score_package(dep, vulns, meta, sc, meta_checked=maintenance and bool(slug),
                                                 notices=notices)
            if maintenance and not slug:
                unknown.append("source_repo")
            packages.append(PackageRisk(dep, vulns, slug, meta, sc, info.get("latest"), score, comp,
                                        sorted(set(unknown)), sc_ev, notices))
        repo_score = score_repo(packages, repo_meta)

        # 7. SBOM, report, trace
        sbom = build_sbom(repo, deps)
        reports = {lang: build_report(repo, repo_meta, repo_ev, packages, repo_score, lang) for lang in ("en", "mr")}
        trace = {lang: check_report(r, ctx.calls) for lang, r in reports.items()}
        return {
            "repo": repo, "ref": fetched.get("ref"), "target": target,
            "manifests": sorted(p for p in files if not is_lockfile(p)),
            "lockfiles": sorted(p for p in files if is_lockfile(p)),
            "repo_meta": repo_meta, "repo_score": repo_score,
            "fetched_via": fetched.get("via"), "fetch_notes": fetched.get("notes"),
            "signals": {"repo_maintenance": repo_meta is not None,
                        "repo_maintenance_source": (repo_meta or {}).get("source"), "github_reachable": not gh_down["flag"]},
            "packages": [p.to_dict() for p in sorted(packages, key=lambda p: (-p.score, p.dep.name))],
            "sbom": sbom, "report": reports, "trace": trace,
            "weights": {"package": WEIGHTS, "repo": REPO_WEIGHTS},
            "osv_backend": "osv-mirror" if self.mirror else "api.osv.dev",
        }
