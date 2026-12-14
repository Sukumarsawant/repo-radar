"""Build and query a local index of the official OSV bulk export.

The export is published by the OSV project at
https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip and holds
the same records api.osv.dev serves. The mirror lets Repo Radar run where
api.osv.dev is unreachable, and makes eval runs reproducible.
"""
from __future__ import annotations

import json
import sqlite3
import sys
import zipfile
from pathlib import Path
from typing import Iterable

import httpx

from .manifests.parsers import norm_pypi
from .versions import ECOSYSTEMS

EXPORT_URL = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"


def norm_name(ecosystem: str, name: str) -> str:
    return norm_pypi(name) if ecosystem == "PyPI" else name


def download(dest_dir: Path, ecosystems: Iterable[str] = ECOSYSTEMS) -> list[Path]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    out = []
    for eco in ecosystems:
        target = dest_dir / f"{eco}.zip"
        with httpx.stream("GET", EXPORT_URL.format(eco=eco), timeout=600, follow_redirects=True) as r:
            r.raise_for_status()
            with open(target, "wb") as f:
                for chunk in r.iter_bytes(1 << 20):
                    f.write(chunk)
        out.append(target)
    return out


def build(db_path: Path, zips: Iterable[Path]) -> dict[str, int]:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = db_path.with_suffix(".building")
    if tmp.exists():
        tmp.unlink()
    conn = sqlite3.connect(tmp)
    conn.executescript("""
        CREATE TABLE vulns (id TEXT PRIMARY KEY, json TEXT NOT NULL);
        CREATE TABLE affected (ecosystem TEXT, name TEXT, vuln_id TEXT);
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
    """)
    counts = {}
    for zp in zips:
        eco = Path(zp).stem
        n = 0
        with zipfile.ZipFile(zp) as z:
            for member in z.namelist():
                if not member.endswith(".json"):
                    continue
                rec = json.loads(z.read(member))
                if rec.get("withdrawn"):
                    continue
                conn.execute("INSERT OR REPLACE INTO vulns VALUES (?,?)", (rec["id"], json.dumps(rec)))
                for aff in rec.get("affected") or []:
                    pkg = aff.get("package") or {}
                    if pkg.get("ecosystem", "").split(":")[0] != eco:
                        continue
                    conn.execute("INSERT INTO affected VALUES (?,?,?)",
                                 (eco, norm_name(eco, pkg.get("name", "")), rec["id"]))
                n += 1
        counts[eco] = n
    conn.execute("CREATE INDEX affected_pkg ON affected(ecosystem, name)")
    conn.execute("INSERT INTO meta VALUES ('counts', ?)", (json.dumps(counts),))
    conn.commit()
    conn.close()
    tmp.replace(db_path)
    return counts


class Mirror:
    def __init__(self, db_path: Path):
        if not Path(db_path).exists():
            raise FileNotFoundError(f"OSV mirror not built: {db_path} (run `python -m reporadar.osv_mirror`)")
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False)

    def records_for(self, ecosystem: str, name: str) -> list[dict]:
        rows = self.conn.execute(
            "SELECT DISTINCT v.json FROM affected a JOIN vulns v ON v.id=a.vuln_id WHERE a.ecosystem=? AND a.name=?",
            (ecosystem, norm_name(ecosystem, name))).fetchall()
        return [json.loads(r[0]) for r in rows]

    def counts(self) -> dict:
        row = self.conn.execute("SELECT value FROM meta WHERE key='counts'").fetchone()
        return json.loads(row[0]) if row else {}


def main(argv: list[str]) -> int:
    from .config import Settings
    s = Settings()
    s.ensure_dirs()
    src = Path(argv[1]) if len(argv) > 1 else s.data_dir / "osv"
    zips = [src / f"{e}.zip" for e in ECOSYSTEMS]
    if not all(z.exists() for z in zips):
        print(f"downloading OSV exports to {src} ...")
        zips = download(src)
    print("indexing ...")
    print(build(s.osv_mirror_path, zips))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
