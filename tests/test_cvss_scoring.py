import pytest

from reporadar.cvss import cvss3_base_score, severity_of
from reporadar.models import Dependency, RepoMeta, Vuln
from reporadar.scoring import WEIGHTS, score_package


def test_cvss_known_vectors():
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert cvss3_base_score("CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N") == 3.1
    assert cvss3_base_score("CVSS:4.0/AV:N") is None


def test_severity_fallbacks():
    assert severity_of({"database_specific": {"severity": "HIGH"}}) == (8.0, "HIGH")
    assert severity_of({"id": "MAL-1"}) == (10.0, "CRITICAL")
    assert severity_of({"id": "X"})[1] == "UNKNOWN"


def _dep(**kw):
    base = dict(ecosystem="npm", name="x", spec="1.0.0", version="1.0.0", manifest="package.json", pinned=True)
    base.update(kw)
    return Dependency(**base)


def test_package_score_components():
    v = Vuln("V1", [], "", 9.8, "CRITICAL", "1.0.1")
    s, comp, unknown = score_package(_dep(), [v, v], None, None, meta_checked=False)
    assert comp["vulns"] == pytest.approx(WEIGHTS["vuln_max_severity"] * 0.98 + WEIGHTS["vuln_extra_count"])
    assert "scorecard" in unknown
    meta = RepoMeta("o/r", True, None, 900, 0, 1, 0)
    s2, comp2, _ = score_package(_dep(), [], meta, 3.0, meta_checked=True)
    assert comp2 == {"archived": 20.0, "stale": 15.0, "bus_factor": 5.0, "scorecard": 10.5}
    s3, _, _ = score_package(_dep(scope="dev"), [], meta, 3.0, meta_checked=True)
    assert s3 == pytest.approx(s2 * WEIGHTS["dev_multiplier"])
    s4, comp4, unk4 = score_package(_dep(version=None, pinned=False), [], None, None, meta_checked=False)
    assert comp4 == {"unresolved": WEIGHTS["unresolved"]} and "version" in unk4
