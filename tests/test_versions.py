from reporadar.versions import (MavenVersion, SemVer, is_exact_pin, max_satisfying, osv_affected,
                                smallest_fix_above)


def test_semver_order_and_prerelease():
    assert SemVer("1.2.3") < SemVer("1.10.0")
    assert SemVer("1.0.0-alpha") < SemVer("1.0.0-alpha.1") < SemVer("1.0.0-beta") < SemVer("1.0.0")
    assert SemVer("v2.0.0+incompatible") == SemVer("2.0.0")


def test_npm_ranges():
    vs = ["1.2.3", "1.2.9", "1.3.0", "1.9.9", "2.0.0", "2.1.0-beta.1"]
    assert max_satisfying("npm", "^1.2.3", vs) == "1.9.9"
    assert max_satisfying("npm", "~1.2.3", vs) == "1.2.9"
    assert max_satisfying("npm", ">=1.3.0 <2.0.0", vs) == "1.9.9"
    assert max_satisfying("npm", "1.x || ^2.0.0", vs) == "2.0.0"
    assert max_satisfying("npm", "1.2.3 - 1.3.0", vs) == "1.3.0"
    assert max_satisfying("npm", "^0.2.3", ["0.2.5", "0.3.0"]) == "0.2.5"
    assert max_satisfying("npm", "*", vs) == "2.0.0"


def test_cargo_and_pypi_requirements():
    assert max_satisfying("crates.io", "1.0", ["0.9.0", "1.0.5", "1.4.0", "2.0.0"]) == "1.4.0"
    assert max_satisfying("crates.io", "=1.0.5", ["1.0.5", "1.0.6"]) == "1.0.5"
    assert max_satisfying("crates.io", ">=1.0, <1.2", ["1.0.5", "1.1.9", "1.2.0"]) == "1.1.9"
    assert max_satisfying("PyPI", ">=2.0,<3", ["1.0", "2.5.1", "3.0", "2.6rc1"]) == "2.5.1"
    assert is_exact_pin("PyPI", "==1.2.3") and not is_exact_pin("PyPI", ">=1.2")
    assert is_exact_pin("npm", "4.17.4") and not is_exact_pin("npm", "^4.17.4")


def test_maven_order():
    assert MavenVersion("1.0-alpha1") < MavenVersion("1.0-beta1") < MavenVersion("1.0-rc1") < MavenVersion("1.0")
    assert MavenVersion("1.0") == MavenVersion("1.0.0")
    assert MavenVersion("2.9.10.8") < MavenVersion("2.10.0")
    assert MavenVersion("1.0") < MavenVersion("1.0-sp1")


def test_osv_range_evaluation():
    aff = {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "1.5"},
                                                       {"introduced": "2.0"}, {"fixed": "2.3"}]}]}
    assert osv_affected("PyPI", "1.2", aff)
    assert not osv_affected("PyPI", "1.5", aff)
    assert not osv_affected("PyPI", "1.9", aff)
    assert osv_affected("PyPI", "2.2.9", aff)
    assert not osv_affected("PyPI", "0.9", aff)
    last = {"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "0.16.0"}]}]}
    assert osv_affected("Go", "0.16.0", last) and not osv_affected("Go", "0.17.0", last)
    assert osv_affected("npm", "9.9.9", {"versions": ["9.9.9"]})
    git_only = {"ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}
    assert not osv_affected("npm", "1.0.0", git_only)


def test_smallest_fix():
    assert smallest_fix_above("PyPI", "3.2.0", ["4.0.4", "3.2.13", "3.1.9"]) == "3.2.13"
    assert smallest_fix_above("npm", "5.0.0", ["4.17.12"]) is None
