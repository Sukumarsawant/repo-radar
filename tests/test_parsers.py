from pathlib import Path

from reporadar.manifests.parsers import (is_lockfile, is_manifest, parse_cargo_toml, parse_go_mod,
                                         parse_package_json, parse_pom, parse_requirements)

FIX = Path(__file__).parent / "fixtures"


def test_detection():
    assert is_manifest("requirements.txt") and is_manifest("requirements-dev.txt")
    assert is_manifest("requirements/base.txt") and is_manifest("sub/package.json")
    assert not is_manifest("README.md") and is_lockfile("package-lock.json") and is_lockfile("Cargo.lock")


def test_requirements():
    deps = parse_requirements("requirements.txt", "Django==3.2.0  # pinned\nrequests>=2.0\n"
                              "Flask[async]==2.0.1 ; python_version > '3'\n-r base.txt\n"
                              "git+https://github.com/a/b\npkg @ https://x/y.whl\nZope.Interface==5.0\n")
    by = {d.name: d for d in deps}
    assert by["django"].version == "3.2.0" and by["django"].pinned
    assert by["requests"].version is None and by["requests"].resolution == "unresolved"
    assert by["flask"].version == "2.0.1"
    assert "zope-interface" in by
    assert len(deps) == 4
    assert parse_requirements("requirements-dev.txt", "pytest==8.0")[0].scope == "dev"


def test_package_json_with_lock_and_yarn():
    pj = '{"dependencies":{"lodash":"^4.17.0","a":"file:../a","alias":"npm:real@2.0.0"},"devDependencies":{"jest":"29.0.0"}}'
    deps = parse_package_json("package.json", pj, '{"packages":{"node_modules/lodash":{"version":"4.17.4"}}}')
    by = {d.name: d for d in deps}
    assert by["lodash"].version == "4.17.4" and by["lodash"].resolution == "lockfile"
    assert by["real"].version == "2.0.0" and by["jest"].scope == "dev" and "a" not in by
    yarn = 'lodash@^4.17.0, lodash@^4.17.4:\n  version "4.17.21"\n  resolved "x"\n'
    deps = parse_package_json("package.json", '{"dependencies":{"lodash":"^4.17.0"}}', None, yarn)
    assert deps[0].version == "4.17.21"


def test_go_mod():
    deps = parse_go_mod("go.mod", (FIX / "pinned" / "go.mod").read_text())
    by = {d.name: d for d in deps}
    assert by["golang.org/x/net"].version == "0.10.0"
    assert by["github.com/spf13/pflag"].scope == "indirect"


def test_cargo():
    toml = ('[package]\nname="a"\n[dependencies]\nserde={version="1.0",features=["derive"]}\nregex="1"\n'
            'local={path="../l"}\nrenamed={package="real-crate",version="=0.3.1"}\n'
            '[target.\'cfg(unix)\'.dependencies]\nlibc="0.2"\n[dev-dependencies]\ntempfile="3"\n')
    lock = '[[package]]\nname="serde"\nversion="1.0.190"\n[[package]]\nname="serde"\nversion="0.9.0"\n'
    by = {d.name: d for d in parse_cargo_toml("Cargo.toml", toml, lock)}
    assert by["serde"].version == "1.0.190" and by["serde"].resolution == "lockfile"
    assert by["regex"].version is None and "local" not in by
    assert by["real-crate"].version == "0.3.1" and by["libc"].scope == "runtime" and by["tempfile"].scope == "dev"


def test_pom_properties_and_management():
    pom = """<project xmlns="http://maven.apache.org/POM/4.0.0"><version>1.0</version>
      <properties><jackson.version>2.9.8</jackson.version></properties>
      <dependencyManagement><dependencies><dependency><groupId>org.x</groupId><artifactId>y</artifactId>
        <version>3.1</version></dependency></dependencies></dependencyManagement>
      <dependencies>
        <dependency><groupId>com.fasterxml.jackson.core</groupId><artifactId>jackson-databind</artifactId>
          <version>${jackson.version}</version></dependency>
        <dependency><groupId>org.x</groupId><artifactId>y</artifactId></dependency>
        <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.12</version><scope>test</scope></dependency>
        <dependency><groupId>a</groupId><artifactId>b</artifactId><version>${missing}</version></dependency>
      </dependencies></project>"""
    by = {d.name: d for d in parse_pom("pom.xml", pom)}
    assert by["com.fasterxml.jackson.core:jackson-databind"].version == "2.9.8"
    assert by["org.x:y"].version == "3.1"
    assert by["junit:junit"].scope == "dev"
    assert by["a:b"].version is None
