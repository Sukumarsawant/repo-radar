"""Plain data objects passed between tools, scoring and the report."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Optional


@dataclass
class Dependency:
    ecosystem: str          # PyPI | npm | Go | crates.io | Maven
    name: str
    spec: str               # requirement as written in the manifest
    version: Optional[str]  # resolved concrete version, None if unresolved
    manifest: str           # path of the manifest it came from
    scope: str = "runtime"  # runtime | dev | indirect
    pinned: bool = False    # exact version written in the manifest
    resolution: str = "manifest"  # manifest | lockfile | registry | unresolved
    evidence: list[str] = field(default_factory=list)  # tool-call ids that produced this

    @property
    def key(self) -> str:
        return f"{self.ecosystem}:{self.name}"

    @property
    def purl(self) -> str:
        eco = {"PyPI": "pypi", "npm": "npm", "Go": "golang", "crates.io": "cargo", "Maven": "maven"}[self.ecosystem]
        name = self.name
        if self.ecosystem == "Maven" and ":" in name:
            g, a = name.split(":", 1)
            name = f"{g}/{a}"
        elif self.ecosystem == "npm" and name.startswith("@"):
            name = "%40" + name[1:]
        ver = f"@{self.version}" if self.version else ""
        return f"pkg:{eco}/{name}{ver}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["purl"] = self.purl
        return d


@dataclass
class Vuln:
    id: str
    aliases: list[str]
    summary: str
    severity: float          # 0-10 (CVSS base score, or mapped from label)
    severity_label: str      # CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
    fixed: Optional[str]     # smallest fixed version above the current one
    malicious: bool = False
    evidence: str = ""       # tool-call id of the osv_query that returned it
    informational: Optional[str] = None  # e.g. "unmaintained": a notice, not a vulnerability

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class RepoMeta:
    full_name: str
    archived: bool
    pushed_at: Optional[str]
    days_since_push: Optional[int]
    open_issues: Optional[int]
    contributors: Optional[int]
    stars: Optional[int]
    evidence: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class PackageRisk:
    dep: Dependency
    vulns: list[Vuln]
    source_repo: Optional[str]
    meta: Optional[RepoMeta]
    scorecard: Optional[float]
    latest: Optional[str]
    score: float
    components: dict[str, float]
    unknown: list[str]
    scorecard_evidence: str = ""
    notices: list = field(default_factory=list)  # informational advisories (unmaintained, notice)

    def to_dict(self) -> dict:
        return {
            "dependency": self.dep.to_dict(),
            "vulns": [v.to_dict() for v in self.vulns],
            "notices": [v.to_dict() for v in self.notices],
            "source_repo": self.source_repo,
            "meta": self.meta.to_dict() if self.meta else None,
            "scorecard": self.scorecard,
            "latest": self.latest,
            "score": round(self.score, 1),
            "components": {k: round(v, 2) for k, v in self.components.items()},
            "unknown": self.unknown,
        }
