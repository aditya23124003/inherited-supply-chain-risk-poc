"""Core data models and ecosystem/identifier normalization helpers."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import unquote, urlparse

ECOSYSTEM_ALIASES = {
    "pypi": "pypi",
    "python": "pypi",
    "npm": "npm",
    "node": "npm",
    "javascript": "npm",
    "go": "go",
    "golang": "go",
}

DEPSDEV_SYSTEM = {
    "pypi": "pypi",
    "npm": "npm",
    "go": "go",
}

OSV_ECOSYSTEM = {
    "pypi": "PyPI",
    "npm": "npm",
    "go": "Go",
}

_PEP503_RE = re.compile(r"[-_.]+")
_GITHUB_OWNER_REPO_RE = re.compile(r"^/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(?:/|$)")
_NON_REPO_GITHUB_OWNERS = frozenset(
    {
        "apps",
        "collections",
        "explore",
        "features",
        "marketplace",
        "orgs",
        "settings",
        "sponsors",
        "topics",
    }
)
_SEMVER_LIKE_RE = re.compile(r"^\d+\.\d+\.\d+")


def normalize_ecosystem(raw: str) -> str:
    key = raw.strip().lower()
    if key not in ECOSYSTEM_ALIASES:
        raise ValueError(f"Unsupported ecosystem: {raw!r}")
    return ECOSYSTEM_ALIASES[key]


def normalize_package_name(ecosystem: str, name: str) -> str:
    eco = normalize_ecosystem(ecosystem)
    cleaned = name.strip()
    if eco == "pypi":
        return _PEP503_RE.sub("-", cleaned).lower()
    if eco == "npm":
        return cleaned.lower()
    return cleaned


def normalize_version(ecosystem: str, version: str) -> str:
    eco = normalize_ecosystem(ecosystem)
    cleaned = version.strip()
    if not cleaned:
        return ""
    if eco == "go" and _SEMVER_LIKE_RE.match(cleaned) and not cleaned.startswith("v"):
        return f"v{cleaned}"
    return cleaned


def parse_purl(purl: str) -> tuple[str, str, str] | None:
    """Parse a package URL into (ecosystem, normalized_name, normalized_version)."""
    if not purl or not purl.startswith("pkg:"):
        return None
    body = purl[4:].split("?", 1)[0].split("#", 1)[0]
    if "/" not in body:
        return None
    raw_type, rest = body.split("/", 1)
    raw_type = raw_type.lower()
    if raw_type not in ECOSYSTEM_ALIASES:
        return None
    eco = ECOSYSTEM_ALIASES[raw_type]

    # For scoped npm packages like pkg:npm/%40babel/core@7.25.0 or pkg:npm/@babel/core@7.25.0,
    # unquote first and split version on the last '@' after index 0.
    unquoted = unquote(rest)
    at_idx = unquoted.rfind("@")
    if at_idx <= 0:
        return None
    raw_name = unquoted[:at_idx]
    raw_version = unquoted[at_idx + 1 :]
    if not raw_name or not raw_version or raw_version.upper() == "UNKNOWN":
        return None

    return (
        eco,
        normalize_package_name(eco, raw_name),
        normalize_version(eco, raw_version),
    )


def canonical_github_repo(url_or_ref: str | None) -> tuple[str | None, str | None]:
    """Extract canonical 'github.com/<owner>/<repo>' or identify a non-GitHub host.

    Returns (canonical_github_repo, non_github_host).
    """
    if not url_or_ref:
        return (None, None)

    raw = url_or_ref.strip()
    if not raw:
        return (None, None)

    # Handle git+https://, git+ssh://git@github.com/..., git://, etc.
    if raw.startswith("git+"):
        raw = raw[4:]
    if raw.startswith("git@") and ":" in raw:
        host_part, path_part = raw[4:].split(":", 1)
        raw = f"https://{host_part}/{path_part.lstrip('/')}"
    elif "://" not in raw:
        # Handle bare project keys like "github.com/owner/repo"
        raw = f"https://{raw}"

    parsed = urlparse(raw)
    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    if not host:
        return (None, None)

    if host != "github.com":
        return (None, host)

    match = _GITHUB_OWNER_REPO_RE.match(parsed.path)
    if not match:
        return (None, None)
    owner, repo = match.group(1), match.group(2)
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not owner or not repo:
        return (None, None)
    if owner.lower() in _NON_REPO_GITHUB_OWNERS:
        return (None, None)
    return (f"github.com/{owner.lower()}/{repo.lower()}", None)


def go_module_github_repo(module_path: str) -> str | None:
    """Fallback mapping for Go modules hosted directly under github.com/<owner>/<repo>."""
    if not module_path.startswith("github.com/"):
        return None
    repo, _ = canonical_github_repo(module_path)
    return repo


@dataclass(frozen=True, order=True)
class PackageKey:
    ecosystem: str
    name: str
    version: str

    @property
    def id(self) -> str:
        return f"{self.ecosystem}:{self.name}@{self.version}"

    @property
    def depsdev_system(self) -> str:
        return DEPSDEV_SYSTEM[self.ecosystem]

    @property
    def osv_ecosystem(self) -> str:
        return OSV_ECOSYSTEM[self.ecosystem]


@dataclass
class SBOMPackage:
    key: PackageKey
    bom_ref: str = ""
    purl: str = ""
    locations: list[str] = field(default_factory=list)
    scopes: set[str] = field(default_factory=set)


@dataclass
class RepoResolution:
    canonical_repo: str | None
    non_github_host: str | None
    source: str  # "deps.dev", "go_module_path", "non_github", "missing", "api_error"


@dataclass
class ScorecardResult:
    repo: str
    status: str  # "ok", "no_scorecard", "api_error"
    score: float | None = None
    date: str = ""
    checks: dict[str, int] = field(default_factory=dict)
    error: str = ""


@dataclass
class DependencyRiskRow:
    root_repo: str
    root_ecosystem: str
    pkg_name: str
    pkg_version: str
    depth: int | None
    depth_label: str  # "direct", "transitive", "unknown"
    resolved_repo: str | None
    non_github_host: str | None
    repo_source: str
    visibility_status: (
        str  # "scored", "no_repo_mapping", "non_github_repo", "no_scorecard", "api_error"
    )
    scorecard_score: float | None
    scorecard_date: str
    is_low_score: bool | None  # None when Scorecard is missing
    osv_ids: list[str]
    canonical_advisories: list[str]
    checks: dict[str, int]
    failing_checks: list[str]
    locations: list[str]
