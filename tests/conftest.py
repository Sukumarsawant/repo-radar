import json
import zipfile
from pathlib import Path

import pytest

from reporadar.agent import Agent
from reporadar.config import Settings
from reporadar.http import Http
from reporadar.osv_mirror import Mirror, build
from reporadar.store import Store

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture
def mirror(tmp_path) -> Mirror:
    zips = []
    by_eco: dict[str, list[Path]] = {}
    for f in sorted((FIX / "osv").glob("*.json")):
        rec = json.loads(f.read_text())
        eco = rec["affected"][0]["package"]["ecosystem"]
        by_eco.setdefault(eco, []).append(f)
    for eco, files in by_eco.items():
        zp = tmp_path / f"{eco}.zip"
        with zipfile.ZipFile(zp, "w") as z:
            for f in files:
                z.write(f, f.name)
        zips.append(zp)
    db = tmp_path / "mirror.sqlite"
    build(db, zips)
    return Mirror(db)


@pytest.fixture
def agent(tmp_path, mirror) -> Agent:
    s = Settings()
    s.data_dir = tmp_path / "data"
    s.github_token = ""
    s.scorecard_enabled = False
    store = Store(s.data_dir / "test.sqlite")
    return Agent(s, store=store, http=Http(store, ""), mirror=mirror)
