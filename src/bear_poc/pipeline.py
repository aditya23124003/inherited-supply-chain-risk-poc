"""End-to-end orchestration for the BEAR inherited supply-chain risk PoC."""

from __future__ import annotations

import csv
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from pathlib import Path

from .analysis import (
    build_analysis_summary,
    build_dependency_risk_csv_rows,
    build_root_summary_rows,
    compute_shared_weak_points,
)
from .clients import DepsDevClient, OsvClient, ScorecardClient, build_alias_groups
from .config import PipelineConfig
from .graph import build_dependency_graph
from .http_cache import CachedHTTPClient
from .models import DependencyRiskRow, PackageKey, RepoResolution, ScorecardResult
from .plots import generate_summary_plot
from .sbom import (
    clone_repo_shallow,
    find_syft_binary,
    generate_cyclonedx_sbom,
    parse_cyclonedx_sbom,
)


def _write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    fieldnames = list(rows[0].keys())
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def _syft_version() -> str:
    try:
        syft_bin = find_syft_binary()
        res = subprocess.run(
            [syft_bin, "--version"], capture_output=True, text=True, timeout=10, check=False
        )
        return res.stdout.strip() or res.stderr.strip() or "unknown"
    except (RuntimeError, OSError, subprocess.SubprocessError):
        return "unknown"


def _log(msg: str) -> None:
    print(f"[bear-poc] {msg}", flush=True)


def run_pipeline(
    config: PipelineConfig,
    refresh_repos: bool = False,
    refresh_sboms: bool = False,
    skip_plot: bool = False,
) -> dict:
    """Execute clone -> Syft SBOM -> graph -> API enrichment -> CSV/JSON/PNG outputs."""
    started_at = datetime.now(UTC).isoformat()
    st = config.settings
    th = config.thresholds

    repo_packages: dict[str, dict] = {}
    root_meta: list[dict] = []
    all_unique_pkgs: set[PackageKey] = set()

    # Step 1: Clone repos & build CycloneDX SBOMs via Syft
    for target in config.repos:
        _log(f"Cloning {target.repo} ({target.ecosystem})...")
        repo_path, commit_sha = clone_repo_shallow(target, st.repos_dir, refresh=refresh_repos)
        sbom_path = st.sbom_dir / f"{target.slug}.cdx.json"
        _log(f"Generating Syft SBOM for {target.repo} @ {commit_sha[:10]}...")
        generate_cyclonedx_sbom(
            repo_path,
            sbom_path,
            manifest_hint=target.manifest_hint,
            refresh=refresh_sboms,
        )
        packages, sbom_edges, direct_names, indirect_names = parse_cyclonedx_sbom(
            sbom_path, repo_path, target.ecosystem
        )

        if st.max_deps_per_repo is not None and len(packages) > st.max_deps_per_repo:
            sorted_keys = sorted(
                packages.keys(),
                key=lambda k: (0 if k.name in direct_names else 1, k.name, k.version),
            )[: st.max_deps_per_repo]
            keep = set(sorted_keys)
            packages = {k: v for k, v in packages.items() if k in keep}
            sbom_edges = [(a, b) for a, b in sbom_edges if a in keep and b in keep]

        _log(
            f"  parsed {len(packages)} unique {target.ecosystem} packages "
            f"({sum(1 for k in packages if k.name in direct_names)} direct, "
            f"{sum(1 for k in packages if k.name in indirect_names)} go.mod indirect, "
            f"{len(sbom_edges)} SBOM edges)"
        )
        repo_packages[target.repo] = {
            "target": target,
            "packages": packages,
            "sbom_edges": sbom_edges,
            "direct_names": direct_names,
            "indirect_names": indirect_names,
        }
        root_meta.append(
            {
                "repo": target.repo,
                "canonical_github": target.canonical_github,
                "ecosystem": target.ecosystem,
                "manifest_hint": target.manifest_hint,
                "commit_sha": commit_sha,
            }
        )
        all_unique_pkgs.update(packages.keys())

    _log(f"Total unique (ecosystem, package, version) tuples across sample: {len(all_unique_pkgs)}")

    with CachedHTTPClient(st.cache_dir, timeout_s=st.request_timeout_s) as http:
        depsdev = DepsDevClient(http)
        scorecard = ScorecardClient(http)
        osv = OsvClient(http, batch_size=st.osv_batch_size)

        # Step 2: Fetch Deps.dev transitive graphs (npm/pypi :dependencies, go :requirements)
        direct_non_go: list[PackageKey] = sorted(
            {
                pkg
                for info in repo_packages.values()
                for pkg in info["packages"]
                if pkg.ecosystem != "go" and pkg.name in info["direct_names"]
            }
        )
        go_pkgs: list[PackageKey] = sorted(
            {pkg for pkg in all_unique_pkgs if pkg.ecosystem == "go"}
        )
        _log(
            f"Fetching Deps.dev graphs ({len(direct_non_go)} direct npm/pypi, "
            f"{len(go_pkgs)} Go :requirements)..."
        )
        depsdev_edges_by_pkg: dict[PackageKey, list[tuple[PackageKey, PackageKey]]] = {}
        go_reqs_by_pkg: dict[PackageKey, list[str]] = {}
        with ThreadPoolExecutor(max_workers=st.max_workers) as pool:
            non_go_futs = {pool.submit(depsdev.get_dependencies, pkg): pkg for pkg in direct_non_go}
            go_futs = {pool.submit(depsdev.get_go_requirements, pkg): pkg for pkg in go_pkgs}
            for fut in as_completed(non_go_futs):
                pkg = non_go_futs[fut]
                depsdev_edges_by_pkg[pkg] = fut.result()
            for fut in as_completed(go_futs):
                pkg = go_futs[fut]
                go_reqs_by_pkg[pkg] = fut.result()

        # Build networkx directed graphs & compute exact shortest depth from root
        depths_by_repo: dict[str, dict[PackageKey, tuple[int | None, str]]] = {}
        for repo_name, info in repo_packages.items():
            extra_edges: list[tuple[PackageKey, PackageKey]] = []
            if info["target"].ecosystem == "go":
                by_name: dict[str, list[PackageKey]] = {}
                for pkg in info["packages"]:
                    by_name.setdefault(pkg.name, []).append(pkg)
                for pkg in info["packages"]:
                    for req_name in go_reqs_by_pkg.get(pkg, []):
                        for dst_pkg in by_name.get(req_name, []):
                            if dst_pkg != pkg:
                                extra_edges.append((pkg, dst_pkg))
            else:
                for pkg in info["packages"]:
                    if pkg.name in info["direct_names"]:
                        extra_edges.extend(depsdev_edges_by_pkg.get(pkg, []))
            _, depths = build_dependency_graph(
                root_id=f"root:{repo_name}",
                packages=info["packages"].keys(),
                direct_names=info["direct_names"],
                sbom_edges=info["sbom_edges"],
                depsdev_edges=extra_edges,
                indirect_names=info["indirect_names"],
            )
            depths_by_repo[repo_name] = depths

        # Step 3: Resolve package -> GitHub repo via Deps.dev
        sorted_pkgs = sorted(all_unique_pkgs)
        _log(
            f"Resolving source repositories for {len(sorted_pkgs)} unique packages via Deps.dev..."
        )
        repo_resolutions: dict[PackageKey, RepoResolution] = {}
        with ThreadPoolExecutor(max_workers=st.max_workers) as pool:
            futs = {pool.submit(depsdev.get_version_repo, pkg): pkg for pkg in sorted_pkgs}
            for fut in as_completed(futs):
                pkg = futs[fut]
                repo_resolutions[pkg] = fut.result()

        # Step 4: Fetch OpenSSF Scorecard for roots + unique resolved GitHub repos
        github_repos: set[str] = {m["canonical_github"] for m in root_meta}
        for res in repo_resolutions.values():
            if res.canonical_repo:
                github_repos.add(res.canonical_repo)

        _log(f"Fetching OpenSSF Scorecard for {len(github_repos)} unique GitHub repos...")
        scorecards: dict[str, ScorecardResult] = {}
        with ThreadPoolExecutor(max_workers=st.max_workers) as pool:
            futs = {pool.submit(scorecard.get_scorecard, r): r for r in sorted(github_repos)}
            for fut in as_completed(futs):
                r = futs[fut]
                scorecards[r] = fut.result()

        for meta in root_meta:
            meta["scorecard"] = scorecards[meta["canonical_github"]]

        # Step 5: Query OSV batch + enrich unique hit IDs with alias info
        _log(f"Querying OSV batch API for {len(sorted_pkgs)} packages...")
        osv_hits, osv_failed = osv.query_batch(sorted_pkgs)
        if osv_failed:
            _log(f"  warning: OSV batch failed for {len(osv_failed)} packages")

        unique_vuln_ids = sorted({vid for ids in osv_hits.values() for vid in ids})
        _log(f"Found {len(unique_vuln_ids)} unique raw OSV IDs; fetching alias metadata...")
        vuln_aliases: dict[str, list[str]] = {}
        with ThreadPoolExecutor(max_workers=st.max_workers) as pool:
            futs = {pool.submit(osv.get_vuln_details, vid): vid for vid in unique_vuln_ids}
            for fut in as_completed(futs):
                vid = futs[fut]
                detail = fut.result()
                aliases = detail.get("aliases") if isinstance(detail, dict) else None
                vuln_aliases[vid] = [str(a) for a in (aliases or [])]

        alias_map = build_alias_groups(vuln_aliases)
        cache_stats = {
            "hits": http.stats.hits,
            "misses": http.stats.misses,
            "errors": http.stats.errors,
        }

    # Step 6: Assemble per-dependency risk rows
    dep_rows: list[DependencyRiskRow] = []
    for repo_name, info in repo_packages.items():
        eco = info["target"].ecosystem
        depths = depths_by_repo[repo_name]
        for pkg_key, sbom_pkg in info["packages"].items():
            depth, depth_label = depths[pkg_key]
            res = repo_resolutions[pkg_key]

            if res.source == "api_error":
                vis_status = "api_error"
                sc_score: float | None = None
                sc_date = ""
                checks: dict[str, int] = {}
            elif res.non_github_host:
                vis_status = "non_github_repo"
                sc_score = None
                sc_date = ""
                checks = {}
            elif not res.canonical_repo:
                vis_status = "no_repo_mapping"
                sc_score = None
                sc_date = ""
                checks = {}
            else:
                sc = scorecards[res.canonical_repo]
                if sc.status == "ok":
                    vis_status = "scored"
                    sc_score = sc.score
                    sc_date = sc.date
                    checks = sc.checks
                elif sc.status == "no_scorecard":
                    vis_status = "no_scorecard"
                    sc_score = None
                    sc_date = ""
                    checks = {}
                else:
                    vis_status = "api_error"
                    sc_score = None
                    sc_date = ""
                    checks = {}

            is_low = (sc_score < th.dependency_low_score) if sc_score is not None else None
            failing = sorted(name for name, val in checks.items() if 0 <= val < th.check_fail_score)
            raw_ids = osv_hits.get(pkg_key, [])
            canon_ids = sorted({alias_map.get(vid, vid) for vid in raw_ids})

            dep_rows.append(
                DependencyRiskRow(
                    root_repo=repo_name,
                    root_ecosystem=eco,
                    pkg_name=pkg_key.name,
                    pkg_version=pkg_key.version,
                    depth=depth,
                    depth_label=depth_label,
                    resolved_repo=res.canonical_repo,
                    non_github_host=res.non_github_host,
                    repo_source=res.source,
                    visibility_status=vis_status,
                    scorecard_score=sc_score,
                    scorecard_date=sc_date,
                    is_low_score=is_low,
                    osv_ids=raw_ids,
                    canonical_advisories=canon_ids,
                    checks=checks,
                    failing_checks=failing,
                    locations=sbom_pkg.locations,
                )
            )

    root_summary_rows = build_root_summary_rows(root_meta, dep_rows, th)
    dep_csv_rows = build_dependency_risk_csv_rows(dep_rows)
    shared_rows = compute_shared_weak_points(dep_rows, th)

    metadata = {
        "started_at": started_at,
        "finished_at": datetime.now(UTC).isoformat(),
        "config_path": str(config.config_path),
        "syft_version": _syft_version(),
        "cache_stats": cache_stats,
        "osv_batch_failures": len(osv_failed),
    }
    summary = build_analysis_summary(
        root_meta=root_meta,
        root_summary_rows=root_summary_rows,
        dep_rows=dep_rows,
        shared_rows=shared_rows,
        thresholds=th,
        metadata=metadata,
    )

    # Step 7: Write outputs
    _write_csv(st.data_dir / "root_summary.csv", root_summary_rows)
    _write_csv(st.data_dir / "dependency_risk.csv", dep_csv_rows)
    _write_csv(st.data_dir / "shared_weak_points.csv", shared_rows)
    (st.data_dir / "analysis_summary.json").write_text(
        json.dumps(summary, indent=2),
        encoding="utf-8",
    )
    if not skip_plot:
        plot_path = st.reports_dir / "inherited_risk_summary.png"
        generate_summary_plot(root_summary_rows, shared_rows, summary, th, plot_path)
        _log(f"Wrote plot: {plot_path}")

    ov = summary["overview"]
    _log(
        f"Done! {ov['root_repos_count']} repos | {ov['dependency_occurrences']} dep occurrences "
        f"({ov['unique_packages']} unique pkgs) | {ov['visibility_gap_pct']}% visibility gap | "
        f"{ov['unique_canonical_advisories']} canonical OSV advisories "
        f"({ov['unique_osv_vuln_ids']} raw IDs) | cache hits={cache_stats['hits']} misses={cache_stats['misses']}"
    )
    return summary
