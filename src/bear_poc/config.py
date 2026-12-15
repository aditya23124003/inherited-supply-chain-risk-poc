"""Configuration loading and validation."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from .models import normalize_ecosystem


@dataclass(frozen=True)
class Thresholds:
    root_good_score: float = 6.5
    dependency_low_score: float = 5.0
    check_fail_score: int = 5
    shared_min_in_degree: int = 2


@dataclass(frozen=True)
class Settings:
    repos_dir: Path = Path("/tmp/bear_repos")
    cache_dir: Path = Path(".cache")
    sbom_dir: Path = Path("data/sboms")
    data_dir: Path = Path("data")
    reports_dir: Path = Path("reports")
    max_workers: int = 6
    osv_batch_size: int = 200
    request_timeout_s: float = 20.0
    max_deps_per_repo: int | None = None


@dataclass(frozen=True)
class RepoTarget:
    repo: str  # "owner/repo"
    ecosystem: str
    manifest_hint: str = ""

    @property
    def canonical_github(self) -> str:
        return f"github.com/{self.repo.lower()}"

    @property
    def clone_url(self) -> str:
        return f"https://github.com/{self.repo}.git"

    @property
    def slug(self) -> str:
        return self.repo.replace("/", "__").lower()


@dataclass(frozen=True)
class PipelineConfig:
    thresholds: Thresholds
    key_checks: list[str]
    settings: Settings
    repos: list[RepoTarget]
    config_path: Path


def load_config(path: Path) -> PipelineConfig:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Config must be a YAML mapping: {path}")

    th_raw = raw.get("thresholds") or {}
    thresholds = Thresholds(
        root_good_score=float(th_raw.get("root_good_score", 6.5)),
        dependency_low_score=float(th_raw.get("dependency_low_score", 5.0)),
        check_fail_score=int(th_raw.get("check_fail_score", 5)),
        shared_min_in_degree=int(th_raw.get("shared_min_in_degree", 2)),
    )

    st_raw = raw.get("settings") or {}
    max_deps = st_raw.get("max_deps_per_repo")
    settings = Settings(
        repos_dir=Path(st_raw.get("repos_dir", "/tmp/bear_repos")),
        cache_dir=Path(st_raw.get("cache_dir", ".cache")),
        sbom_dir=Path(st_raw.get("sbom_dir", "data/sboms")),
        data_dir=Path(st_raw.get("data_dir", "data")),
        reports_dir=Path(st_raw.get("reports_dir", "reports")),
        max_workers=max(1, int(st_raw.get("max_workers", 6))),
        osv_batch_size=max(1, min(1000, int(st_raw.get("osv_batch_size", 200)))),
        request_timeout_s=float(st_raw.get("request_timeout_s", 20.0)),
        max_deps_per_repo=int(max_deps) if max_deps is not None else None,
    )

    key_checks = list(
        raw.get("key_checks")
        or [
            "Maintained",
            "Vulnerabilities",
            "Branch-Protection",
            "Code-Review",
            "Security-Policy",
        ]
    )

    repos_raw = raw.get("repos") or []
    if not repos_raw:
        raise ValueError("Config must list at least one repo under 'repos'.")

    repos: list[RepoTarget] = []
    for entry in repos_raw:
        repo_name = str(entry["repo"]).strip()
        if "/" not in repo_name:
            raise ValueError(f"Expected 'owner/repo', got {repo_name!r}")
        eco = normalize_ecosystem(str(entry["ecosystem"]))
        repos.append(
            RepoTarget(
                repo=repo_name,
                ecosystem=eco,
                manifest_hint=str(entry.get("manifest_hint", "")),
            )
        )

    return PipelineConfig(
        thresholds=thresholds,
        key_checks=key_checks,
        settings=settings,
        repos=repos,
        config_path=path,
    )
