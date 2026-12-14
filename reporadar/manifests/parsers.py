"""Parse dependency manifests and lockfiles into Dependency records.

Supported: requirements*.txt, package.json (+ package-lock.json / yarn.lock),
go.mod, Cargo.toml (+ Cargo.lock), pom.xml. Only direct dependencies are
listed; lockfiles are used to find the version that is actually installed.
"""
from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from pathlib import PurePosixPath
from typing import Optional

from ..models import Dependency
from ..versions import is_exact_pin, max_satisfying

MANIFEST_NAMES = ("package.json", "go.mod", "Cargo.toml", "pom.xml")
LOCKFILE_NAMES = ("package-lock.json", "yarn.lock", "Cargo.lock")


def is_manifest(path: str) -> bool:
    name = PurePosixPath(path).name
    if name in MANIFEST_NAMES:
        return True
    parent = PurePosixPath(path).parent.name
    return bool(re.fullmatch(r"requirements[\w\-.]*\.txt", name)) or (parent == "requirements" and name.endswith(".txt"))


def is_lockfile(path: str) -> bool:
    return PurePosixPath(path).name in LOCKFILE_NAMES


def norm_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# ------------------------------------------------------------ requirements ---

_REQ_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(\[[^\]]*\])?\s*(.*)$")


def parse_requirements(path: str, text: str) -> list[Dependency]:
    deps = []
    scope = "dev" if re.search(r"(dev|test|lint|doc|ci)", PurePosixPath(path).name, re.I) else "runtime"
    text = text.replace("\\\n", " ")
    for raw in text.splitlines():
        line = raw.split(" #")[0].strip()
        if not line or line.startswith(("#", "-", "git+", "http:", "https:", "file:", ".")):
            continue
        line = line.split(";")[0].strip()  # environment markers
        line = re.split(r"\s+--hash", line)[0].strip()
        if "@" in line and "://" in line:
            continue  # direct URL reference
        m = _REQ_RE.match(line)
        if not m:
            continue
        name, spec = norm_pypi(m.group(1)), m.group(3).strip().replace(" ", "")
        pinned = is_exact_pin("PyPI", spec)
        version = spec.lstrip("=") if pinned else None
        deps.append(Dependency("PyPI", name, spec, version, path, scope, pinned,
                               "manifest" if pinned else "unresolved"))
    return deps


# ---------------------------------------------------------------- npm ---

def _npm_lock_versions(lock_text: Optional[str], yarn_text: Optional[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    if lock_text:
        try:
            data = json.loads(lock_text)
        except json.JSONDecodeError:
            data = {}
        pk = data.get("packages") or {}
        for key, info in pk.items():
            if key.startswith("node_modules/") and "node_modules/" not in key[len("node_modules/"):]:
                name = key[len("node_modules/"):]
                if info.get("version"):
                    out.setdefault(name, []).append(info["version"])
        if not pk:
            for name, info in (data.get("dependencies") or {}).items():
                if isinstance(info, dict) and info.get("version"):
                    out.setdefault(name, []).append(info["version"])
    if yarn_text:
        current: list[str] = []
        for line in yarn_text.splitlines():
            if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
                current = []
                for sel in line.rstrip(":").split(","):
                    sel = sel.strip().strip('"')
                    at = sel.rfind("@")
                    if at > 0:
                        current.append(sel[:at])
            m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
            if m and current:
                for n in current:
                    out.setdefault(n, []).append(m.group(1))
                current = []
    return out


def parse_package_json(path: str, text: str, lock_text: Optional[str] = None,
                       yarn_text: Optional[str] = None) -> list[Dependency]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    locked = _npm_lock_versions(lock_text, yarn_text)
    deps = []
    for section, scope in (("dependencies", "runtime"), ("optionalDependencies", "runtime"),
                           ("devDependencies", "dev")):
        for name, spec in (data.get(section) or {}).items():
            if not isinstance(spec, str):
                continue
            spec = spec.strip()
            if spec.startswith("npm:"):
                alias = spec[4:]
                at = alias.rfind("@")
                name, spec = (alias[:at], alias[at + 1:]) if at > 0 else (alias, "*")
            if re.match(r"^(file:|link:|git|http|workspace:|github:|[\w\-]+/[\w\-.]+$)", spec):
                continue
            pinned = is_exact_pin("npm", spec)
            version, resolution = None, "unresolved"
            cands = locked.get(name) or []
            if cands:
                best = max_satisfying("npm", spec, cands) or (cands[0] if len(set(cands)) == 1 else None)
                if best:
                    version, resolution = best, "lockfile"
            if version is None and pinned:
                version, resolution = spec.lstrip("=v"), "manifest"
            deps.append(Dependency("npm", name, spec, version, path, scope, pinned, resolution))
    return deps


# ----------------------------------------------------------------- Go ---

def parse_go_mod(path: str, text: str) -> list[Dependency]:
    deps = []
    in_block = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        body = None
        if in_block:
            body = line
        elif line.startswith("require ") and "(" not in line:
            body = line[len("require "):]
        if not body or body.startswith("//"):
            continue
        indirect = "// indirect" in body
        parts = body.split("//")[0].split()
        if len(parts) < 2:
            continue
        mod, ver = parts[0], parts[1]
        deps.append(Dependency("Go", mod, ver, ver.lstrip("v").replace("+incompatible", ""), path,
                               "indirect" if indirect else "runtime", True, "manifest"))
    return deps


# --------------------------------------------------------------- Cargo ---

def parse_cargo_toml(path: str, text: str, lock_text: Optional[str] = None) -> list[Dependency]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    ws = (data.get("workspace") or {}).get("dependencies") or {}
    locked: dict[str, list[str]] = {}
    if lock_text:
        try:
            for pkg in tomllib.loads(lock_text).get("package", []):
                locked.setdefault(pkg["name"], []).append(pkg["version"])
        except tomllib.TOMLDecodeError:
            pass
    tables: list[tuple[dict, str]] = []
    for key, scope in (("dependencies", "runtime"), ("build-dependencies", "runtime"), ("dev-dependencies", "dev")):
        tables.append((data.get(key) or {}, scope))
        for tgt in (data.get("target") or {}).values():
            if isinstance(tgt, dict):
                tables.append((tgt.get(key) or {}, scope))
    if not data.get("package") and ws:
        tables.append((ws, "runtime"))  # virtual workspace root: list shared deps once
    deps = []
    seen = set()
    for table, scope in tables:
        for name, spec in table.items():
            real = name
            if isinstance(spec, dict):
                if spec.get("workspace"):
                    w = ws.get(name, {})
                    spec = {**(w if isinstance(w, dict) else {"version": w}), **{k: v for k, v in spec.items() if k != "workspace"}}
                if "path" in spec and "version" not in spec or "git" in spec:
                    continue
                real = spec.get("package", name)
                spec = spec.get("version")
            if not isinstance(spec, str) or (real, scope) in seen:
                continue
            seen.add((real, scope))
            version, resolution = None, "unresolved"
            if locked.get(real):
                best = max_satisfying("crates.io", spec, locked[real])
                if best:
                    version, resolution = best, "lockfile"
            pinned = is_exact_pin("crates.io", spec)
            if version is None and pinned:
                version, resolution = spec.lstrip("= "), "manifest"
            deps.append(Dependency("crates.io", real, spec, version, path, scope, pinned, resolution))
    return deps


# --------------------------------------------------------------- Maven ---

def parse_pom(path: str, text: str) -> list[Dependency]:
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return []
    ns = {"m": root.tag[1:].split("}")[0]} if root.tag.startswith("{") else {}
    p = "m:" if ns else ""

    def find(el, tag):
        return el.find(f"{p}{tag}", ns)

    def txt(el, tag) -> Optional[str]:
        x = find(el, tag)
        return x.text.strip() if x is not None and x.text else None

    props = {}
    pe = find(root, "properties")
    if pe is not None:
        for child in pe:
            props[child.tag.split("}")[-1]] = (child.text or "").strip()
    pver = txt(root, "version") or (txt(find(root, "parent"), "version") if find(root, "parent") is not None else None)
    if pver:
        props.setdefault("project.version", pver)

    def subst(v: Optional[str]) -> Optional[str]:
        for _ in range(5):
            if not v or "${" not in v:
                return v
            v = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), v)
        return v

    managed = {}
    dm = find(root, "dependencyManagement")
    if dm is not None and find(dm, "dependencies") is not None:
        for d in find(dm, "dependencies").findall(f"{p}dependency", ns):
            managed[f"{txt(d, 'groupId')}:{txt(d, 'artifactId')}"] = subst(txt(d, "version"))
    deps = []
    ds = find(root, "dependencies")
    if ds is None:
        return deps
    for d in ds.findall(f"{p}dependency", ns):
        g, a = subst(txt(d, "groupId")), subst(txt(d, "artifactId"))
        if not g or not a:
            continue
        name = f"{g}:{a}"
        spec = subst(txt(d, "version")) or managed.get(name)
        scope = "dev" if (txt(d, "scope") or "") in ("test", "provided") else "runtime"
        ok = bool(spec) and "${" not in spec and not spec.startswith(("[", "("))
        deps.append(Dependency("Maven", name, spec or "", spec if ok else None, path, scope, ok,
                               "manifest" if ok else "unresolved"))
    return deps


# ------------------------------------------------------------- dispatch ---

def parse_manifest(path: str, text: str, siblings: dict[str, str]) -> list[Dependency]:
    """`siblings` maps lockfile names in the same directory to their text."""
    name = PurePosixPath(path).name
    if name == "package.json":
        return parse_package_json(path, text, siblings.get("package-lock.json"), siblings.get("yarn.lock"))
    if name == "go.mod":
        return parse_go_mod(path, text)
    if name == "Cargo.toml":
        return parse_cargo_toml(path, text, siblings.get("Cargo.lock"))
    if name == "pom.xml":
        return parse_pom(path, text)
    if is_manifest(path):
        return parse_requirements(path, text)
    return []
