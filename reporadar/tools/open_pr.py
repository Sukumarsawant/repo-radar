"""open_pr: bump one pinned dependency in a pull request — only after an explicit approval.

Flow: `propose_pr` writes a pending proposal (the exact file change) to SQLite and
returns its id. Nothing touches GitHub until `approve_and_open_pr` is called with
that id. The PR is opened from a branch in a repository the token can push to
(the user's fork or their own repo).
"""
from __future__ import annotations

import base64
import re
from typing import Optional
from urllib.parse import quote

from ..http import Http, HttpError
from ..store import Store


class ApprovalRequired(Exception):
    pass


def bump_line(ecosystem: str, text: str, name: str, old: str, new: str) -> str:
    """Rewrite one pinned version in a manifest; raises if the pin isn't found exactly once."""
    if ecosystem == "PyPI":
        pat = re.compile(rf"(?im)^({re.escape(name).replace('-', '[-_.]')}(\[[^\]]*\])?\s*==\s*){re.escape(old)}\b")
    elif ecosystem == "npm":
        pat = re.compile(rf'("{re.escape(name)}"\s*:\s*"[=v]?){re.escape(old)}(")')
    elif ecosystem == "Go":
        pat = re.compile(rf"(?m)^(\s*(?:require\s+)?{re.escape(name)}\s+v){re.escape(old)}\b")
    elif ecosystem == "crates.io":
        pat = re.compile(rf'(?m)^({re.escape(name)}\s*=\s*(?:\{{[^}}]*version\s*=\s*)?"=?){re.escape(old)}(")')
    elif ecosystem == "Maven":
        _g, a = name.split(":", 1)
        pat = re.compile(rf"(<artifactId>{re.escape(a)}</artifactId>\s*<version>){re.escape(old)}(</version>)")
    else:
        raise ValueError(ecosystem)
    matches = pat.findall(text)
    if len(matches) != 1:
        raise ValueError(f"expected exactly one pin of {name} {old}, found {len(matches)}")
    return pat.sub(lambda m: m.group(1) + new + (m.group(m.lastindex) if m.lastindex and m.group(m.lastindex) in ('"', '</version>') else ""), text, count=1)


def propose_pr(store: Store, repo: str, manifest: str, ecosystem: str, name: str, old: str, new: str,
               original_text: str, evidence: list[str]) -> dict:
    new_text = bump_line(ecosystem, original_text, name, old, new)
    proposal = {"repo": repo, "manifest": manifest, "ecosystem": ecosystem, "package": name,
                "from": old, "to": new, "evidence": evidence,
                "title": f"Bump {name} from {old} to {new}",
                "body": f"Repo Radar found known vulnerabilities in {name} {old} (evidence {', '.join(evidence)}). "
                        f"{new} is the highest of the fixed versions those advisories list, so it is the lowest version that clears all of them.",
                "new_text": new_text}
    pid = store.add_proposal(repo, proposal)
    return {"proposal_id": pid, "status": "pending", **{k: v for k, v in proposal.items() if k != "new_text"}}


def approve_and_open_pr(store: Store, http: Http, proposal_id: int, approved_by: str,
                        head_repo: Optional[str] = None) -> dict:
    """Open the PR for a pending proposal. `approved_by` must be a non-empty human identifier."""
    if not approved_by or not approved_by.strip():
        raise ApprovalRequired("an explicit approval (approved_by) is required to open a PR")
    rec = store.get_proposal(proposal_id)
    if rec is None:
        raise ValueError(f"no proposal {proposal_id}")
    if rec["status"] != "pending":
        raise ValueError(f"proposal {proposal_id} is {rec['status']}")
    if not http.github_token:
        raise ApprovalRequired("GITHUB_TOKEN is required to open a PR")
    p = rec["proposal"]
    base_repo = p["repo"]
    head_repo = head_repo or base_repo
    info = http.get_json(f"https://api.github.com/repos/{base_repo}")
    base_branch = info["default_branch"]
    ref = http.get_json(f"https://api.github.com/repos/{head_repo}/git/ref/heads/{quote(base_branch)}")
    branch = f"repo-radar/bump-{re.sub(r'[^A-Za-z0-9.-]+', '-', p['package'])}-{p['to']}"
    resp = http.request("POST", f"https://api.github.com/repos/{head_repo}/git/refs", cache=False,
                        json_body={"ref": f"refs/heads/{branch}", "sha": ref["object"]["sha"]})
    if resp.status_code not in (201, 422):  # 422: branch already exists
        raise HttpError(resp.status_code, "create ref", resp.text[:200])
    cur = http.request("GET", f"https://api.github.com/repos/{head_repo}/contents/{quote(p['manifest'])}?ref={quote(branch)}",
                       cache=False).json()
    put = http.request("PUT", f"https://api.github.com/repos/{head_repo}/contents/{quote(p['manifest'])}", cache=False,
                       json_body={"message": p["title"], "branch": branch, "sha": cur["sha"],
                                  "content": base64.b64encode(p["new_text"].encode()).decode()})
    if put.status_code not in (200, 201):
        raise HttpError(put.status_code, "update file", put.text[:200])
    owner = head_repo.split("/")[0]
    pr = http.request("POST", f"https://api.github.com/repos/{base_repo}/pulls", cache=False,
                      json_body={"title": p["title"], "body": p["body"], "base": base_branch,
                                 "head": branch if head_repo == base_repo else f"{owner}:{branch}"})
    if pr.status_code != 201:
        raise HttpError(pr.status_code, "open PR", pr.text[:200])
    result = {"url": pr.json().get("html_url"), "number": pr.json().get("number"), "approved_by": approved_by}
    store.set_proposal(proposal_id, "opened", result)
    return result
