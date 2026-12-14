import base64
import time

import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from reporadar.api import create_app
from reporadar.http import Http, RateLimiter
from reporadar.store import Store
from reporadar.tools.open_pr import ApprovalRequired, approve_and_open_pr, bump_line, propose_pr


def test_bump_line_each_ecosystem():
    assert bump_line("PyPI", "Django==3.2.0\nx==1", "django", "3.2.0", "3.2.13") == "Django==3.2.13\nx==1"
    assert '"lodash": "4.17.12"' in bump_line("npm", '{"lodash": "4.17.4"}', "lodash", "4.17.4", "4.17.12")
    assert "golang.org/x/net v0.17.0" in bump_line("Go", "require golang.org/x/net v0.10.0\n", "golang.org/x/net", "0.10.0", "0.17.0")
    assert 'smallvec = "=1.6.1"' in bump_line("crates.io", 'smallvec = "=1.6.0"\n', "smallvec", "1.6.0", "1.6.1")
    pom = "<artifactId>jackson-databind</artifactId>\n <version>2.9.8</version>"
    assert "<version>2.9.10.8</version>" in bump_line("Maven", pom, "com.fasterxml.jackson.core:jackson-databind", "2.9.8", "2.9.10.8")
    with pytest.raises(ValueError):
        bump_line("PyPI", "Django>=3.2", "django", "3.2.0", "3.2.13")


def _proposal(store):
    return propose_pr(store, "acme/shop", "requirements.txt", "PyPI", "django", "3.2.0", "3.2.13",
                      "Django==3.2.0\n", ["E3"])


def test_pr_needs_explicit_approval_and_token(tmp_path):
    store = Store(tmp_path / "s.sqlite")
    prop = _proposal(store)
    assert prop["status"] == "pending" and prop["to"] == "3.2.13"
    with pytest.raises(ApprovalRequired):
        approve_and_open_pr(store, Http(store, "tok"), prop["proposal_id"], approved_by="  ")
    with pytest.raises(ApprovalRequired):
        approve_and_open_pr(store, Http(store, ""), prop["proposal_id"], approved_by="sukumar")
    assert store.get_proposal(prop["proposal_id"])["status"] == "pending"


@respx.mock
def test_pr_opens_after_approval(tmp_path):
    store = Store(tmp_path / "s.sqlite")
    prop = _proposal(store)
    gh = "https://api.github.com/repos/acme/shop"
    respx.get(gh).respond(json={"default_branch": "main"})
    respx.get(f"{gh}/git/ref/heads/main").respond(json={"object": {"sha": "abc"}})
    ref = respx.post(f"{gh}/git/refs").respond(201, json={})
    respx.get(url__startswith=f"{gh}/contents/requirements.txt").respond(json={"sha": "f1"})
    put = respx.put(f"{gh}/contents/requirements.txt").respond(200, json={})
    respx.post(f"{gh}/pulls").respond(201, json={"html_url": "https://github.com/acme/shop/pull/7", "number": 7})
    res = approve_and_open_pr(store, Http(store, "ghp_" + "x" * 36), prop["proposal_id"], approved_by="sukumar")
    assert res["number"] == 7
    body = put.calls[0].request.read()
    assert base64.b64encode(b"Django==3.2.13\n") in body
    assert b"repo-radar/bump-django-3.2.13" in ref.calls[0].request.read()
    assert store.get_proposal(prop["proposal_id"])["status"] == "opened"
    with pytest.raises(ValueError):  # a proposal is used once
        approve_and_open_pr(store, Http(store, "tok"), prop["proposal_id"], approved_by="sukumar")


def test_rate_limiter_spaces_requests():
    rl = RateLimiter()
    t = time.monotonic()
    for _ in range(3):
        rl.wait("crates.io")  # 1 request per second
    assert time.monotonic() - t >= 1.9


@respx.mock
def test_http_retries_and_redacts(tmp_path):
    store = Store(tmp_path / "s.sqlite")
    route = respx.get("https://pypi.org/pypi/x/json").mock(side_effect=[
        httpx.Response(429, headers={"Retry-After": "0"}), httpx.Response(200, json={"ok": 1})])
    h = Http(store, "")
    assert h.get_json("https://pypi.org/pypi/x/json") == {"ok": 1} and route.call_count == 2
    assert h.get_json("https://pypi.org/pypi/x/json") == {"ok": 1} and route.call_count == 2  # cached


def test_api_scan_example_and_trace(agent):
    client = TestClient(create_app(agent))
    assert client.get("/api/health").json()["ok"]
    assert "mixed-stack" in client.get("/api/examples").json()
    assert client.post("/api/scan", json={"target": "/etc"}).status_code == 400
    assert client.post("/api/scan", json={"target": "example:../../etc"}).status_code == 400
    sid = client.post("/api/scan", json={"target": "example:mixed-stack", "maintenance": False}).json()["scan_id"]
    for _ in range(100):
        s = client.get(f"/api/scans/{sid}").json()
        if s["status"] != "running":
            break
        time.sleep(0.05)
    assert s["status"] == "done", s
    assert s["result"]["trace"]["en"]["rate"] == 1.0
    r = client.post(f"/api/scans/{sid}/propose-pr", json={"package": "django"})
    assert r.status_code == 400 and "GitHub" in r.json()["detail"]
    r = client.post("/api/proposals/1/approve", json={"approve": False, "approved_by": "x"})
    assert r.status_code == 400
