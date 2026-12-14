"""HTTP API for the dashboard. Read-only except the approval endpoint, which needs an explicit approver."""
from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .agent import Agent
from .config import Settings
from .pr import propose_from_scan
from .tools.open_pr import ApprovalRequired, approve_and_open_pr

log = logging.getLogger("reporadar.api")
EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


class ScanRequest(BaseModel):
    target: str = Field(..., description="GitHub URL or owner/repo")
    ref: Optional[str] = None
    maintenance: bool = True


class ProposeRequest(BaseModel):
    package: str


class ApproveRequest(BaseModel):
    approve: bool
    approved_by: str
    head_repo: Optional[str] = None


def create_app(agent: Optional[Agent] = None, static_dir: Optional[Path] = None) -> FastAPI:
    app = FastAPI(title="Repo Radar", version="0.1.0")
    state = {"agent": agent}

    def get_agent() -> Agent:
        if state["agent"] is None:
            state["agent"] = Agent(Settings())
        return state["agent"]

    @app.get("/api/health")
    def health():
        a = get_agent()
        return {"ok": True, "osv_backend": "osv-mirror" if a.mirror else "api.osv.dev",
                "github_token": bool(a.http.github_token)}

    @app.post("/api/scan", status_code=202)
    def scan(req: ScanRequest):
        a = get_agent()
        target = req.target.strip()
        if target.startswith("example:"):
            # bundled sample projects (examples/<name>) so the dashboard works without network access
            name = target.split(":", 1)[1]
            ex = EXAMPLES_DIR / name
            if not name.replace("-", "").replace("_", "").isalnum() or not ex.is_dir():
                raise HTTPException(400, f"no bundled example called {name!r}")
            target = str(ex)
        else:
            try:
                from .tools.fetch_manifest import parse_repo_url
                parse_repo_url(target)
            except ValueError as e:
                raise HTTPException(400, str(e))
        scan_id = a.start(target, req.ref)

        def run():
            try:
                a.scan(target, req.ref, req.maintenance, scan_id=scan_id)
            except Exception:  # stored on the scan row by Agent.scan
                log.exception("scan %s failed", scan_id)

        threading.Thread(target=run, daemon=True).start()
        return {"scan_id": scan_id, "status": "running"}

    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: int):
        s = get_agent().store.get_scan(scan_id)
        if not s:
            raise HTTPException(404, "no such scan")
        return s

    @app.get("/api/examples")
    def examples():
        return sorted(p.name for p in EXAMPLES_DIR.iterdir() if p.is_dir()) if EXAMPLES_DIR.is_dir() else []

    @app.get("/api/repos/{owner}/{repo}/scans")
    def history(owner: str, repo: str):
        return get_agent().store.scans_for(f"{owner}/{repo}")

    @app.post("/api/scans/{scan_id}/propose-pr")
    def propose(scan_id: int, req: ProposeRequest):
        try:
            return propose_from_scan(get_agent(), scan_id, req.package)
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.post("/api/proposals/{proposal_id}/approve")
    def approve(proposal_id: int, req: ApproveRequest):
        if not req.approve:
            raise HTTPException(400, "approval not given")
        a = get_agent()
        try:
            return approve_and_open_pr(a.store, a.http, proposal_id, req.approved_by, req.head_repo)
        except ApprovalRequired as e:
            raise HTTPException(403, str(e))
        except ValueError as e:
            raise HTTPException(400, str(e))

    static_dir = static_dir or Path(__file__).resolve().parent.parent / "frontend" / "dist"
    if static_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=static_dir / "assets"), name="assets")

        @app.get("/{path:path}")
        def spa(path: str):
            f = static_dir / path
            if path and f.is_file():
                return FileResponse(f)
            return FileResponse(static_dir / "index.html")

    return app


app = create_app()
