"""API clients for Deps.dev v3, OpenSSF Scorecard, and OSV v1."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Sequence
from urllib.parse import quote

from .http_cache import CachedHTTPClient
from .models import (
    PackageKey,
    RepoResolution,
    ScorecardResult,
    canonical_github_repo,
    go_module_github_repo,
    normalize_ecosystem,
    normalize_package_name,
    normalize_version,
)

DEPSDEV_BASE = "https://api.deps.dev/v3"
SCORECARD_BASE = "https://api.scorecard.dev/projects"
OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"


class DepsDevClient:
    """Resolve package-to-GitHub-repo mappings and transitive dependency edges via Deps.dev."""

    def __init__(self, http: CachedHTTPClient) -> None:
        self.http = http

    def get_version_repo(self, pkg: PackageKey) -> RepoResolution:
        enc_name = quote(pkg.name, safe="")
        enc_ver = quote(pkg.version, safe="")
        url = f"{DEPSDEV_BASE}/systems/{pkg.depsdev_system}/packages/{enc_name}/versions/{enc_ver}"
        status, data, _ = self.http.get_json("depsdev_version", url)

        if status == 200 and isinstance(data, dict):
            # Prefer structured relatedProjects with relationType == SOURCE_REPO,
            # ranking attested/verified provenance ahead of UNVERIFIED_METADATA.
            source_projects = [
                proj
                for proj in (data.get("relatedProjects") or [])
                if str(proj.get("relationType", "")).upper() == "SOURCE_REPO"
            ]
            source_projects.sort(
                key=lambda p: (
                    1
                    if str(p.get("relationProvenance", "")).upper() == "UNVERIFIED_METADATA"
                    else 0
                )
            )
            for proj in source_projects:
                proj_id = str((proj.get("projectKey") or {}).get("id", ""))
                gh_repo, other_host = canonical_github_repo(proj_id)
                if gh_repo:
                    return RepoResolution(gh_repo, None, "deps.dev")
                if other_host:
                    return RepoResolution(None, other_host, "non_github")

            # Fall back to links labeled SOURCE_REPO.
            non_gh: str | None = None
            for link in data.get("links") or []:
                if str(link.get("label", "")).upper() != "SOURCE_REPO":
                    continue
                gh_repo, other_host = canonical_github_repo(str(link.get("url", "")))
                if gh_repo:
                    return RepoResolution(gh_repo, None, "deps.dev")
                if other_host and non_gh is None:
                    non_gh = other_host
            if non_gh:
                return RepoResolution(None, non_gh, "non_github")

        if status in (200, 404):
            if pkg.ecosystem == "go":
                fallback = go_module_github_repo(pkg.name)
                if fallback:
                    return RepoResolution(fallback, None, "go_module_path")
            return RepoResolution(None, None, "missing")

        return RepoResolution(None, None, "api_error")

    def get_dependencies(self, pkg: PackageKey) -> list[tuple[PackageKey, PackageKey]]:
        enc_name = quote(pkg.name, safe="")
        enc_ver = quote(pkg.version, safe="")
        url = (
            f"{DEPSDEV_BASE}/systems/{pkg.depsdev_system}/packages/{enc_name}"
            f"/versions/{enc_ver}:dependencies"
        )
        status, data, _ = self.http.get_json("depsdev_deps", url)
        if status != 200 or not isinstance(data, dict):
            return []

        nodes: list[PackageKey | None] = []
        for node in data.get("nodes") or []:
            vk = node.get("versionKey") or {}
            raw_sys = str(vk.get("system", "")).strip()
            raw_name = str(vk.get("name", "")).strip()
            raw_ver = str(vk.get("version", "")).strip()
            if not raw_sys or not raw_name or not raw_ver:
                nodes.append(None)
                continue
            try:
                eco = normalize_ecosystem(raw_sys)
            except ValueError:
                nodes.append(None)
                continue
            nodes.append(
                PackageKey(
                    ecosystem=eco,
                    name=normalize_package_name(eco, raw_name),
                    version=normalize_version(eco, raw_ver),
                )
            )

        edges: list[tuple[PackageKey, PackageKey]] = []
        for edge in data.get("edges") or []:
            src_idx = edge.get("fromNode")
            dst_idx = edge.get("toNode")
            if not isinstance(src_idx, int) or not isinstance(dst_idx, int):
                continue
            if 0 <= src_idx < len(nodes) and 0 <= dst_idx < len(nodes):
                src_pkg, dst_pkg = nodes[src_idx], nodes[dst_idx]
                if src_pkg and dst_pkg and src_pkg != dst_pkg:
                    edges.append((src_pkg, dst_pkg))
        return edges

    def get_go_requirements(self, pkg: PackageKey) -> list[str]:
        """Fetch direct Go module requirements via Deps.dev :requirements (v3 lacks Go :dependencies)."""
        if pkg.ecosystem != "go":
            return []
        enc_name = quote(pkg.name, safe="")
        enc_ver = quote(pkg.version, safe="")
        url = f"{DEPSDEV_BASE}/systems/go/packages/{enc_name}/versions/{enc_ver}:requirements"
        status, data, _ = self.http.get_json("depsdev_go_req", url)
        if status != 200 or not isinstance(data, dict):
            return []
        go_block = data.get("go") or {}
        names: list[str] = []
        for req in go_block.get("directDependencies") or []:
            raw_name = str(req.get("name", "")).strip()
            if raw_name:
                names.append(normalize_package_name("go", raw_name))
        return names


class ScorecardClient:
    """Fetch OpenSSF Scorecard overall and per-check scores."""

    def __init__(self, http: CachedHTTPClient) -> None:
        self.http = http

    def get_scorecard(self, canonical_repo: str) -> ScorecardResult:
        url = f"{SCORECARD_BASE}/{canonical_repo}"
        status, data, err = self.http.get_json("scorecard", url)
        if status == 404:
            return ScorecardResult(repo=canonical_repo, status="no_scorecard")
        if status != 200 or not isinstance(data, dict):
            return ScorecardResult(repo=canonical_repo, status="api_error", error=err)

        raw_score = data.get("score")
        score = float(raw_score) if isinstance(raw_score, (int, float)) else None
        if score is not None and score < 0:
            # Scorecard returns -1 if an aggregate score could not be computed.
            score = None

        checks: dict[str, int] = {}
        for check in data.get("checks") or []:
            name = str(check.get("name", "")).strip()
            c_score = check.get("score")
            if name and isinstance(c_score, (int, float)):
                checks[name] = int(c_score)

        return ScorecardResult(
            repo=canonical_repo,
            status="ok" if score is not None else "no_scorecard",
            score=score,
            date=str(data.get("date", "")),
            checks=checks,
        )


def _query_digest(queries: Sequence[dict]) -> str:
    payload = json.dumps(queries, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def parse_osv_batch_response(
    chunk_pkgs: Sequence[PackageKey],
    response_data: dict,
) -> tuple[dict[PackageKey, list[str]], list[tuple[PackageKey, str]]]:
    """Parse one OSV querybatch response into (hits_by_pkg, paginated_followups)."""
    hits: dict[PackageKey, list[str]] = defaultdict(list)
    followups: list[tuple[PackageKey, str]] = []
    results = response_data.get("results") or []
    for pkg, result in zip(chunk_pkgs, results, strict=False):
        if not isinstance(result, dict):
            continue
        for vuln in result.get("vulns") or []:
            vid = str(vuln.get("id", "")).strip()
            if vid:
                hits[pkg].append(vid)
        token = str(result.get("next_page_token", "")).strip()
        if token:
            followups.append((pkg, token))
    return dict(hits), followups


def _canonical_advisory_id(members: set[str]) -> str:
    cves = sorted(m for m in members if m.startswith("CVE-"))
    if cves:
        return cves[0]
    ghsas = sorted(m for m in members if m.startswith("GHSA-"))
    if ghsas:
        return ghsas[0]
    return sorted(members)[0]


def build_alias_groups(vuln_aliases: dict[str, list[str]]) -> dict[str, str]:
    """Map each OSV vuln ID to one canonical advisory ID using union-find over aliases."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    for vid, aliases in vuln_aliases.items():
        find(vid)
        for alias in aliases:
            if alias:
                union(vid, alias)

    groups: dict[str, set[str]] = defaultdict(set)
    for node in list(parent):
        groups[find(node)].add(node)

    mapping: dict[str, str] = {}
    for vid in vuln_aliases:
        mapping[vid] = _canonical_advisory_id(groups[find(vid)])
    return mapping


class OsvClient:
    """Query OSV querybatch (with pagination) and enrich unique hits with alias metadata."""

    def __init__(self, http: CachedHTTPClient, batch_size: int = 200) -> None:
        self.http = http
        self.batch_size = max(1, min(1000, batch_size))

    def query_batch(
        self, packages: Sequence[PackageKey]
    ) -> tuple[dict[PackageKey, list[str]], set[PackageKey]]:
        """Query OSV for all packages.

        Returns (vulns_by_pkg, failed_packages).
        """
        unique_pkgs = sorted(set(packages))
        vulns_by_pkg: dict[PackageKey, set[str]] = {pkg: set() for pkg in unique_pkgs}
        failed_pkgs: set[PackageKey] = set()

        for start in range(0, len(unique_pkgs), self.batch_size):
            chunk = unique_pkgs[start : start + self.batch_size]
            pending: list[tuple[PackageKey, str | None]] = [(pkg, None) for pkg in chunk]
            max_pages = 10
            pages = 0

            while pending and pages < max_pages:
                pages += 1
                queries = []
                current_pkgs = []
                for pkg, token in pending:
                    q: dict = {
                        "package": {"name": pkg.name, "ecosystem": pkg.osv_ecosystem},
                        "version": pkg.version,
                    }
                    if token:
                        q["page_token"] = token
                    queries.append(q)
                    current_pkgs.append(pkg)

                cache_key = f"querybatch:{_query_digest(queries)}"
                status, data, _ = self.http.post_json(
                    "osv_batch",
                    cache_key,
                    OSV_QUERYBATCH_URL,
                    {"queries": queries},
                )
                if status != 200 or not isinstance(data, dict):
                    failed_pkgs.update(current_pkgs)
                    break

                hits, followups = parse_osv_batch_response(current_pkgs, data)
                for pkg, ids in hits.items():
                    vulns_by_pkg[pkg].update(ids)
                pending = followups

        return {pkg: sorted(ids) for pkg, ids in vulns_by_pkg.items()}, failed_pkgs

    def get_vuln_details(self, vuln_id: str) -> dict | None:
        url = f"{OSV_VULN_URL}/{quote(vuln_id, safe='')}"
        status, data, _ = self.http.get_json("osv_vuln", url)
        if status == 200 and isinstance(data, dict):
            return data
        return None
