"""Runtime settings, read from the environment (see .env.example)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env(name: str, default: str = "") -> str:
    value = os.environ.get(name, "")
    return value if value != "" else default


@dataclass
class Settings:
    github_token: str = field(default_factory=lambda: _env("GITHUB_TOKEN"))
    # "api" queries api.osv.dev; "mirror" uses the official OSV bulk export on disk.
    osv_mode: str = field(default_factory=lambda: _env("OSV_MODE", "api"))
    data_dir: Path = field(default_factory=lambda: Path(_env("REPORADAR_DATA", "./data")))
    anthropic_api_key: str = field(default_factory=lambda: _env("ANTHROPIC_API_KEY"))
    anthropic_model: str = field(default_factory=lambda: _env("ANTHROPIC_MODEL", "claude-sonnet-5-5"))
    scorecard_enabled: bool = field(default_factory=lambda: _env("SCORECARD", "on") != "off")
    max_manifests: int = 12
    include_dev: bool = field(default_factory=lambda: _env("INCLUDE_DEV", "on") != "off")

    @property
    def db_path(self) -> Path:
        return self.data_dir / "reporadar.sqlite"

    @property
    def osv_mirror_path(self) -> Path:
        return self.data_dir / "osv_mirror.sqlite"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
