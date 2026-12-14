"""CVSS v3.x base score from a vector string (FIRST CVSS 3.1 specification, section 7)."""
from __future__ import annotations

import math
from typing import Optional

_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def _roundup(x: float) -> float:
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_base_score(vector: str) -> Optional[float]:
    if not vector or not vector.startswith("CVSS:3"):
        return None
    try:
        m = dict(p.split(":", 1) for p in vector.split("/")[1:])
        scope = m["S"]
        iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["I"][m["I"]]) * (1 - _W["A"][m["A"]])
        impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * _PR[scope][m["PR"]] * _W["UI"][m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    if scope == "U":
        return _roundup(min(impact + expl, 10))
    return _roundup(min(1.08 * (impact + expl), 10))


LABEL_SCORE = {"CRITICAL": 9.5, "HIGH": 8.0, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 2.5}


def label_for(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


def severity_of(osv: dict) -> tuple[float, str]:
    """Best available severity for an OSV record: CVSS v3 vector, else the advisory's own label."""
    for sev in osv.get("severity") or []:
        if sev.get("type") == "CVSS_V3":
            s = cvss3_base_score(sev.get("score", ""))
            if s is not None:
                return s, label_for(s)
    labels = [(osv.get("database_specific") or {}).get("severity")]
    for aff in osv.get("affected") or []:
        labels.append((aff.get("ecosystem_specific") or {}).get("severity"))
        labels.append((aff.get("database_specific") or {}).get("severity"))
    for lab in labels:
        if isinstance(lab, str) and lab.upper() in LABEL_SCORE:
            s = LABEL_SCORE[lab.upper()]
            return s, label_for(s)
    if osv.get("id", "").startswith("MAL-"):
        return 10.0, "CRITICAL"
    return 5.0, "UNKNOWN"  # documented default when an advisory gives no severity
