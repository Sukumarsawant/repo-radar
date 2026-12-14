"""Version ordering and range matching for each ecosystem Repo Radar supports.

OSV ranges are evaluated with the algorithm from the OSV schema spec; npm and
Cargo requirement strings are resolved with node-semver / Cargo rules.
"""
from __future__ import annotations

import re
from functools import total_ordering
from typing import Callable, Iterable, Optional

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

ECOSYSTEMS = ("PyPI", "npm", "Go", "crates.io", "Maven")

# ---------------------------------------------------------------- SemVer ---

_SEMVER_RE = re.compile(
    r"^v?(?P<maj>0|[1-9]\d*|\d+)(?:\.(?P<min>\d+))?(?:\.(?P<pat>\d+))?"
    r"(?:-(?P<pre>[0-9A-Za-z.\-]+))?(?:\+(?P<build>[0-9A-Za-z.\-]+))?$"
)


@total_ordering
class SemVer:
    """Semantic version (also used for Go module versions without the leading v)."""

    __slots__ = ("major", "minor", "patch", "pre")

    def __init__(self, text: str):
        text = text.strip()
        if text.endswith("+incompatible"):
            text = text[: -len("+incompatible")]
        m = _SEMVER_RE.match(text)
        if not m:
            raise ValueError(f"not a semver: {text!r}")
        self.major = int(m.group("maj"))
        self.minor = int(m.group("min") or 0)
        self.patch = int(m.group("pat") or 0)
        pre = m.group("pre")
        self.pre: tuple = tuple(pre.split(".")) if pre else ()

    def _key(self):
        return (self.major, self.minor, self.patch)

    @staticmethod
    def _cmp_pre(a: tuple, b: tuple) -> int:
        if a == b:
            return 0
        if not a:
            return 1  # release > prerelease
        if not b:
            return -1
        for x, y in zip(a, b):
            if x == y:
                continue
            xd, yd = x.isdigit(), y.isdigit()
            if xd and yd:
                return -1 if int(x) < int(y) else 1
            if xd != yd:
                return -1 if xd else 1
            return -1 if x < y else 1
        return -1 if len(a) < len(b) else 1

    def __eq__(self, other):
        return isinstance(other, SemVer) and self._key() == other._key() and self.pre == other.pre

    def __lt__(self, other):
        if self._key() != other._key():
            return self._key() < other._key()
        return self._cmp_pre(self.pre, other.pre) < 0

    def __hash__(self):
        return hash((self._key(), self.pre))

    def __repr__(self):
        base = f"{self.major}.{self.minor}.{self.patch}"
        return base + ("-" + ".".join(self.pre) if self.pre else "")


# ----------------------------------------------------------------- Maven ---

_QUALIFIERS = {"alpha": 1, "a": 1, "beta": 2, "b": 2, "milestone": 3, "m": 3, "rc": 4, "cr": 4,
               "snapshot": 5, "": 6, "ga": 6, "final": 6, "release": 6, "sp": 7}


@total_ordering
class MavenVersion:
    """Simplified Maven ComparableVersion: numeric parts, then known qualifiers."""

    def __init__(self, text: str):
        self.text = text.strip()
        parts = re.split(r"[.\-]", self.text.lower())
        items = []
        for p in parts:
            m = re.match(r"^(\d+)([a-z]*)(\d*)$", p)
            if m and m.group(1):
                items.append((0, int(m.group(1)), ""))
                if m.group(2):
                    items.append((1, _QUALIFIERS.get(m.group(2), 0), m.group(2)))
                    if m.group(3):
                        items.append((0, int(m.group(3)), ""))
            else:
                q = re.match(r"^([a-z]+)(\d*)$", p)
                if q:
                    items.append((1, _QUALIFIERS.get(q.group(1), 0), q.group(1)))
                    if q.group(2):
                        items.append((0, int(q.group(2)), ""))
                else:
                    items.append((2, 0, p))
        while items and items[-1][0] == 0 and items[-1][1] == 0 and len(items) > 1:
            items.pop()
        self.items = items

    def _norm(self, n):
        out = list(self.items)
        while len(out) < n:
            out.append((0, 0, ""))  # missing numeric parts count as 0, missing qualifier as release
        return out

    def __eq__(self, other):
        n = max(len(self.items), len(other.items))
        return self._cmp(other, n) == 0

    def _cmp(self, other, n):
        for a, b in zip(self._norm(n), other._norm(n)):
            if a == b:
                continue
            # a numeric part beats a qualifier at the same position (1.0.1 > 1.0-rc1)
            if a[0] != b[0]:
                if a == (0, 0, "") and b[0] == 1:
                    return 1 if b[1] < 6 else (-1 if b[1] > 6 else 0)
                if b == (0, 0, "") and a[0] == 1:
                    return -1 if a[1] < 6 else (1 if a[1] > 6 else 0)
                return -1 if a[0] > b[0] else 1
            if a[1] != b[1]:
                return -1 if a[1] < b[1] else 1
            if a[2] != b[2]:
                return -1 if a[2] < b[2] else 1
        return 0

    def __lt__(self, other):
        n = max(len(self.items), len(other.items))
        return self._cmp(other, n) < 0

    def __hash__(self):
        return hash(self.text)

    def __repr__(self):
        return self.text


# ------------------------------------------------------------- dispatch ---

def parse_version(ecosystem: str, text: str):
    """Return a comparable version object, or None if the string can't be parsed."""
    if text is None:
        return None
    text = str(text).strip()
    try:
        if ecosystem == "PyPI":
            return Version(text)
        if ecosystem in ("npm", "crates.io", "Go"):
            return SemVer(text)
        if ecosystem == "Maven":
            return MavenVersion(text)
    except (InvalidVersion, ValueError):
        return None
    return None


def is_prerelease(ecosystem: str, v) -> bool:
    if ecosystem == "PyPI":
        return bool(v.is_prerelease)
    if isinstance(v, SemVer):
        return bool(v.pre)
    if isinstance(v, MavenVersion):
        return any(i[0] == 1 and i[1] < 6 for i in v.items)
    return False


# ------------------------------------------------------- OSV evaluation ---

def osv_affected(ecosystem: str, version: str, affected: dict) -> bool:
    """True if `version` is affected according to one OSV `affected[]` entry.

    Follows https://ossf.github.io/osv-schema/#evaluation: explicit `versions`
    list first, then ECOSYSTEM / SEMVER ranges (GIT ranges are ignored).
    """
    if version in (affected.get("versions") or []):
        return True
    v = parse_version(ecosystem, version)
    if v is None:
        return False
    for rng in affected.get("ranges") or []:
        if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        events = []
        for ev in rng.get("events") or []:
            (kind, val), = ev.items()
            if kind == "limit":
                continue
            if kind == "introduced" and val == "0":
                events.append((None, kind, val))
                continue
            pv = parse_version(ecosystem, val)
            if pv is None:
                continue
            events.append((pv, kind, val))
        events = _sort_events(events)
        state = False
        for pv, kind, _ in events:
            if kind == "introduced":
                if pv is None or v >= pv:
                    state = True
            elif kind == "fixed":
                if v >= pv:
                    state = False
            elif kind == "last_affected":
                if v > pv:
                    state = False
        if state:
            return True
    return False


def _sort_events(events):
    zero = [e for e in events if e[0] is None]
    rest = [e for e in events if e[0] is not None]
    # stable sort keeps introduced before fixed when equal
    order = {"introduced": 0, "last_affected": 1, "fixed": 2}
    import functools

    def cmp(a, b):
        if a[0] < b[0]:
            return -1
        if b[0] < a[0]:
            return 1
        return order[a[1]] - order[b[1]]

    rest.sort(key=functools.cmp_to_key(cmp))
    return zero + rest


def osv_fixed_versions(ecosystem: str, affected: dict) -> list[str]:
    out = []
    for rng in affected.get("ranges") or []:
        if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        for ev in rng.get("events") or []:
            if "fixed" in ev:
                out.append(ev["fixed"])
    return out


def smallest_fix_above(ecosystem: str, current: str, fixes: Iterable[str]) -> Optional[str]:
    cv = parse_version(ecosystem, current)
    cands = []
    for f in fixes:
        pv = parse_version(ecosystem, f)
        if pv is not None and (cv is None or pv > cv):
            cands.append((pv, f))
    if not cands:
        return None
    import functools
    cands.sort(key=functools.cmp_to_key(lambda a, b: -1 if a[0] < b[0] else (1 if b[0] < a[0] else 0)))
    return cands[0][1]


# -------------------------------------------------- requirement resolution ---

def _sv(text: str) -> SemVer:
    return SemVer(text)


def _partial(text: str):
    """Parse a possibly partial version like 1, 1.2, 1.x, 1.2.* -> (parts list)."""
    text = text.strip().lstrip("=v").strip()
    if text in ("", "*", "x", "X", "latest"):
        return []
    core = text.split("-")[0].split("+")[0]
    parts = []
    for p in core.split("."):
        if p in ("x", "X", "*"):
            break
        parts.append(int(p))
    pre = text[len(core):]
    return parts, pre


def _expand(op: str, text: str) -> list[tuple[str, SemVer]]:
    """Turn one npm/cargo comparator into primitive (op, version) constraints."""
    res = _partial(text)
    if res == []:
        return []
    parts, pre = res
    n = len(parts)
    p = parts + [0] * (3 - n)
    base = SemVer(f"{p[0]}.{p[1]}.{p[2]}{pre}")
    if op in ("", "="):
        if n == 3:
            return [("=", base)]
        if n == 0:
            return []
        upper = SemVer(f"{p[0] + 1}.0.0-0") if n == 1 else SemVer(f"{p[0]}.{p[1] + 1}.0-0")
        return [(">=", base), ("<", upper)]
    if op == "^":
        if p[0] > 0 or n == 1:
            upper = SemVer(f"{p[0] + 1}.0.0-0")
        elif p[1] > 0 or n == 2:
            upper = SemVer(f"0.{p[1] + 1}.0-0")
        else:
            upper = SemVer(f"0.0.{p[2] + 1}-0")
        return [(">=", base), ("<", upper)]
    if op == "~":
        upper = SemVer(f"{p[0] + 1}.0.0-0") if n == 1 else SemVer(f"{p[0]}.{p[1] + 1}.0-0")
        return [(">=", base), ("<", upper)]
    if op in (">", ">="):
        if op == ">" and n < 3:
            nxt = SemVer(f"{p[0] + 1}.0.0-0") if n == 1 else SemVer(f"{p[0]}.{p[1] + 1}.0-0")
            return [(">=", nxt)]
        return [(op, base)]
    if op in ("<", "<="):
        if op == "<=" and n < 3:
            nxt = SemVer(f"{p[0] + 1}.0.0-0") if n == 1 else SemVer(f"{p[0]}.{p[1] + 1}.0-0")
            return [("<", nxt)]
        return [(op, base)]
    raise ValueError(op)


_CMP_RE = re.compile(r"(\^|~>|~|>=|<=|>|<|=)?\s*(v?[0-9xX*][0-9A-Za-z.\-+*]*)")


def _parse_set(text: str, cargo: bool) -> list[tuple[str, SemVer]]:
    text = text.strip()
    if " - " in text:
        lo, hi = [t.strip() for t in text.split(" - ", 1)]
        cons = [(">=", c[1]) for c in _expand(">=", lo)]
        hp = _partial(hi)
        if hp and len(hp[0]) < 3:
            cons += _expand("<=", hi)
        elif hp:
            cons += [("<=", SemVer(hi.lstrip("v")))]
        return cons
    cons = []
    tokens = re.split(r",\s*|\s+(?=[\^~><=v0-9*xX])", text) if cargo else re.split(r"\s+", text)
    for tok in tokens:
        tok = tok.strip().rstrip(",")
        if not tok:
            continue
        m = _CMP_RE.fullmatch(tok.replace(" ", ""))
        if not m:
            raise ValueError(f"bad comparator {tok!r}")
        op = m.group(1) or ""
        if op == "~>":
            op = "~"
        if cargo and op == "":
            op = "^"  # Cargo: bare "1.2" means caret
        cons += _expand(op, m.group(2))
    return cons


def _satisfies(v: SemVer, cons: list[tuple[str, SemVer]]) -> bool:
    for op, c in cons:
        if op == "=" and not v == c:
            return False
        if op == ">=" and v < c:
            return False
        if op == ">" and not c < v:
            return False
        if op == "<" and not v < c:
            return False
        if op == "<=" and c < v:
            return False
    # prerelease versions only match a comparator on the same major.minor.patch
    if v.pre and not any(c.pre and c._key() == v._key() for _, c in cons):
        return False
    return True


def range_matcher(ecosystem: str, spec: str) -> Callable[[str], bool]:
    """Return a predicate saying whether a concrete version satisfies a requirement."""
    spec = (spec or "").strip()
    if ecosystem == "PyPI":
        try:
            ss = SpecifierSet(spec)
        except InvalidSpecifier:
            return lambda _v: False
        return lambda v: ss.contains(v, prereleases=False)
    if ecosystem in ("npm", "crates.io"):
        cargo = ecosystem == "crates.io"
        try:
            alts = [_parse_set(a, cargo) for a in spec.split("||")] if spec not in ("", "*", "latest") else [[]]
        except (ValueError, IndexError):
            return lambda _v: False

        def pred(v: str) -> bool:
            try:
                sv = SemVer(v)
            except ValueError:
                return False
            return any(_satisfies(sv, a) for a in alts)

        return pred
    return lambda v: v == spec


def max_satisfying(ecosystem: str, spec: str, versions: Iterable[str]) -> Optional[str]:
    pred = range_matcher(ecosystem, spec)
    best = None
    best_v = None
    for v in versions:
        if not pred(v):
            continue
        pv = parse_version(ecosystem, v)
        if pv is None or is_prerelease(ecosystem, pv):
            continue
        if best_v is None or best_v < pv:
            best, best_v = v, pv
    return best


def is_exact_pin(ecosystem: str, spec: str) -> bool:
    spec = (spec or "").strip()
    if ecosystem == "PyPI":
        return bool(re.fullmatch(r"===?\s*[0-9][0-9A-Za-z.\-+!]*", spec)) and "*" not in spec
    if ecosystem == "npm":
        return bool(re.fullmatch(r"=?v?\d+\.\d+\.\d+(-[0-9A-Za-z.\-]+)?", spec))
    if ecosystem == "crates.io":
        return spec.startswith("=") and bool(re.fullmatch(r"=\s*\d+\.\d+\.\d+.*", spec))
    return True
