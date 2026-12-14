from pathlib import Path

from reporadar.redact import REDACTED, redact
from reporadar.tools.osv_query import query_mirror
from reporadar.trace import check_claim

FIX = Path(__file__).parent / "fixtures"


def test_mirror_query_matches_versions_and_dedupes(mirror):
    res = query_mirror(mirror, [
        {"ecosystem": "npm", "name": "lodash", "version": "4.17.4"},
        {"ecosystem": "npm", "name": "lodash", "version": "4.17.12"},
        {"ecosystem": "PyPI", "name": "Django", "version": "3.2.0"},
        {"ecosystem": "npm", "name": "left-pad", "version": "1.3.0"},
        {"ecosystem": "npm", "name": "evil-pkg", "version": "1.0.0"},
    ])
    assert [v["id"] for v in res[0]] == ["GHSA-test-lodash"] and res[0][0]["fixed"] == "4.17.12"
    assert res[1] == []
    assert len(res[2]) == 1 and res[2][0]["fixed"] == "3.2.13"  # PYSEC and GHSA duplicates collapse
    assert res[3] == []  # withdrawn advisories are not indexed
    assert res[4][0]["malicious"]


def test_local_scan_end_to_end(agent):
    r = agent.scan(str(FIX / "pinned"), maintenance=False)
    names = {p["dependency"]["name"]: p for p in r["packages"]}
    assert r["repo_score"]["verdict"] == "vulnerable"
    assert names["django"]["vulns"][0]["id"] in ("PYSEC-test-django", "GHSA-dup-django")
    assert names["lodash"]["dependency"]["version"] == "4.17.4"
    assert names["golang.org/x/net"]["vulns"][0]["id"] == "GO-test-net"
    assert names["evil-pkg"]["score"] == 100.0  # malicious packages are not discounted for being dev-only
    assert names["click"]["vulns"] == []
    assert r["trace"]["en"]["rate"] == 1.0 and r["trace"]["mr"]["rate"] == 1.0
    assert len(r["report"]["en"]["fix_plan"]) == 3 and len(r["report"]["en"]["top_risks"]) <= 5
    assert any("अपग्रेड" in c["text"] for c in r["report"]["mr"]["fix_plan"])
    assert r["sbom"]["bomFormat"] == "CycloneDX" and len(r["sbom"]["components"]) == len(r["packages"])
    tools = {c["tool"] for c in r["tool_calls"]}
    assert {"fetch_manifest", "parse_manifests", "osv_query"} <= tools
    assert r["diff"] is None
    # second scan of the same repo is compared with the first
    r2 = agent.scan(str(FIX / "pinned"), maintenance=False)
    assert r2["diff"]["previous_scan_id"] == r["scan_id"] and r2["diff"]["new_vulns"] == []
    stored = agent.store.calls_for(r2["scan_id"])
    assert len(stored) == len(r2["tool_calls"])


def test_trace_rejects_invented_facts(agent):
    r = agent.scan(str(FIX / "pinned"), maintenance=False)
    calls = {c["id"]: c for c in r["tool_calls"]}
    claim = dict(r["report"]["en"]["top_risks"][0])
    assert check_claim(claim, calls)["traceable"]
    fake = dict(claim, facts=dict(claim["facts"], vuln_id="CVE-2099-0001"))
    assert not check_claim(fake, calls)["traceable"]
    assert not check_claim(dict(claim, evidence=[]), calls)["traceable"]


def test_redaction():
    token = "ghp_" + "a" * 36
    out = redact({"url": f"https://x/?t={token}", "Authorization": "Bearer abc", "nested": [f"token {token}"]})
    assert token not in str(out) and out["Authorization"] == REDACTED


def test_unmaintained_notice_is_not_a_vulnerability(tmp_path, agent):
    import json
    import zipfile
    from reporadar.osv_mirror import Mirror, build
    rec = {"id": "RUSTSEC-2099-0001", "summary": "x is unmaintained",
           "affected": [{"package": {"ecosystem": "crates.io", "name": "oldcrate"},
                         "ranges": [{"type": "SEMVER", "events": [{"introduced": "0.0.0-0"}]}],
                         "database_specific": {"informational": "unmaintained"}}]}
    z = tmp_path / "crates.io.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("RUSTSEC-2099-0001.json", json.dumps(rec))
    build(tmp_path / "m2.sqlite", [z])
    agent.mirror = Mirror(tmp_path / "m2.sqlite")
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "Cargo.toml").write_text('[package]\nname="p"\n[dependencies]\noldcrate="=1.0.0"\n')
    r = agent.scan(str(proj), maintenance=False)
    p = r["packages"][0]
    assert p["vulns"] == [] and p["notices"][0]["id"] == "RUSTSEC-2099-0001"
    assert r["repo_score"]["verdict"] == "clean" and "unmaintained_notice" in p["components"]
    assert "unmaintained" in r["report"]["en"]["top_risks"][0]["text"] and r["trace"]["en"]["rate"] == 1.0
