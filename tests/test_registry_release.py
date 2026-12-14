import respx

from reporadar.http import Http
from reporadar.scoring import score_repo
from reporadar.tools.registry_release import own_package, registry_release


def test_own_package_detection():
    assert own_package({"package.json": '{"name": "request"}'}) == ("npm", "request")
    assert own_package({"package.json": '{"name": "x", "private": true}'}) is None
    assert own_package({"Cargo.toml": '[package]\nname = "fd-find"\n'}) == ("crates.io", "fd-find")
    assert own_package({"go.mod": "module github.com/spf13/cobra\n"}) == ("Go", "github.com/spf13/cobra")
    pom = '<project xmlns="http://maven.apache.org/POM/4.0.0"><groupId>org.a</groupId><artifactId>b</artifactId></project>'
    assert own_package({"pom.xml": pom}) == ("Maven", "org.a:b")


@respx.mock
def test_npm_release_and_deprecation():
    respx.get("https://registry.npmjs.org/request").respond(json={
        "dist-tags": {"latest": "2.88.2"}, "time": {"2.88.2": "2020-02-11T16:35:16Z"},
        "versions": {"2.88.2": {"deprecated": "request has been deprecated",
                                "repository": {"url": "git+https://github.com/request/request.git"}}}})
    r = registry_release(Http(None, ""), "npm", "request")
    assert r["deprecated"] and r["source_repo"] == "request/request" and r["days_since_release"] > 730
    verdict = score_repo([], {"source": "registry", "deprecated": True, "days_since_release": 10})
    assert verdict["verdict"] == "abandoned"
    stale_only = score_repo([], {"source": "registry", "deprecated": False, "days_since_release": 2000})
    assert stale_only["verdict"] == "clean" and "repo_stale" in stale_only["components"]


def test_npm_shorthand_repository():
    from reporadar.tools.registry import github_slug
    assert github_slug("palantir/tslint") == "palantir/tslint"
    assert github_slug("github:palantir/tslint") == "palantir/tslint"
    assert github_slug("https://gitlab.com/a/b") is None


@respx.mock
def test_go_release_and_deprecated_comment():
    respx.get("https://proxy.golang.org/github.com/pkg/errors/@latest").respond(
        json={"Version": "v0.9.1", "Time": "2020-01-14T19:47:44Z"})
    respx.get("https://proxy.golang.org/github.com/pkg/errors/@v/v0.9.1.mod").respond(
        text="// Deprecated: use the standard library.\nmodule github.com/pkg/errors\n")
    r = registry_release(Http(None, ""), "Go", "github.com/pkg/errors")
    assert r["deprecated"] and r["source_repo"] == "pkg/errors"
