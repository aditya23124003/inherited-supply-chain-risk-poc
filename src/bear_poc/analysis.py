"""Aggregation, visibility-gap accounting, and BEAR research-question analysis."""

from __future__ import annotations

from collections import Counter, defaultdict

from .config import Thresholds
from .models import DependencyRiskRow, ScorecardResult

CHECK_COLUMNS = [
    ("Maintained", "check_maintained"),
    ("Vulnerabilities", "check_vulnerabilities"),
    ("Branch-Protection", "check_branch_protection"),
    ("Code-Review", "check_code_review"),
    ("Security-Policy", "check_security_policy"),
]


def _pct(num: int, denom: int) -> float:
    return round((100.0 * num / denom), 1) if denom > 0 else 0.0


def build_dependency_risk_csv_rows(dep_rows: list[DependencyRiskRow]) -> list[dict]:
    out: list[dict] = []
    for r in sorted(
        dep_rows,
        key=lambda x: (
            x.root_repo,
            x.depth if x.depth is not None else 999,
            x.pkg_name,
            x.pkg_version,
        ),
    ):
        item = {
            "root_repo": r.root_repo,
            "root_ecosystem": r.root_ecosystem,
            "pkg_name": r.pkg_name,
            "pkg_version": r.pkg_version,
            "depth": "" if r.depth is None else r.depth,
            "depth_label": r.depth_label,
            "resolved_repo": r.resolved_repo or "",
            "non_github_host": r.non_github_host or "",
            "repo_source": r.repo_source,
            "visibility_status": r.visibility_status,
            "scorecard_score": "" if r.scorecard_score is None else r.scorecard_score,
            "scorecard_date": r.scorecard_date,
            "is_low_score": "" if r.is_low_score is None else str(r.is_low_score).lower(),
            "osv_count": len(r.osv_ids),
            "osv_ids": ";".join(r.osv_ids),
            "canonical_advisory_count": len(r.canonical_advisories),
            "canonical_advisories": ";".join(r.canonical_advisories),
        }
        for check_name, col_name in CHECK_COLUMNS:
            val = r.checks.get(check_name)
            item[col_name] = "" if val is None else val
        item["failing_checks"] = ";".join(r.failing_checks)
        item["locations"] = ";".join(r.locations)
        out.append(item)
    return out


def build_root_summary_rows(
    root_meta: list[dict],
    dep_rows: list[DependencyRiskRow],
    thresholds: Thresholds,
) -> list[dict]:
    by_root: dict[str, list[DependencyRiskRow]] = defaultdict(list)
    for row in dep_rows:
        by_root[row.root_repo].append(row)

    summary_rows: list[dict] = []
    for meta in root_meta:
        repo = meta["repo"]
        sc: ScorecardResult = meta["scorecard"]
        rows = by_root.get(repo, [])
        total = len(rows)

        depth_counts = Counter(r.depth_label for r in rows)
        vis_counts = Counter(r.visibility_status for r in rows)
        scored = vis_counts.get("scored", 0)
        gap_total = total - scored

        low_rows = [r for r in rows if r.is_low_score is True]
        osv_rows = [r for r in rows if r.osv_ids]
        unique_osv = sorted({vid for r in osv_rows for vid in r.osv_ids})
        unique_canon = sorted({cid for r in osv_rows for cid in r.canonical_advisories})

        low_depth = Counter(r.depth_label for r in low_rows)
        osv_depth = Counter(r.depth_label for r in osv_rows)

        item = {
            "repo": repo,
            "ecosystem": meta["ecosystem"],
            "commit_sha": meta["commit_sha"][:12],
            "manifest_hint": meta["manifest_hint"],
            "scorecard_status": sc.status,
            "scorecard_score": "" if sc.score is None else sc.score,
            "scorecard_date": sc.date,
            "is_good_root": (
                "" if sc.score is None else str(sc.score >= thresholds.root_good_score).lower()
            ),
            "total_deps": total,
            "direct_deps": depth_counts.get("direct", 0),
            "transitive_deps": depth_counts.get("transitive", 0),
            "unknown_depth_deps": depth_counts.get("unknown", 0),
            "scored_deps": scored,
            "visibility_gap_count": gap_total,
            "visibility_gap_pct": _pct(gap_total, total),
            "gap_no_repo": vis_counts.get("no_repo_mapping", 0),
            "gap_non_github": vis_counts.get("non_github_repo", 0),
            "gap_no_scorecard": vis_counts.get("no_scorecard", 0),
            "gap_api_error": vis_counts.get("api_error", 0),
            "low_score_deps_total": len(low_rows),
            "low_score_deps_direct": low_depth.get("direct", 0),
            "low_score_deps_transitive": low_depth.get("transitive", 0),
            "low_score_deps_unknown": low_depth.get("unknown", 0),
            "osv_affected_deps_total": len(osv_rows),
            "osv_affected_deps_direct": osv_depth.get("direct", 0),
            "osv_affected_deps_transitive": osv_depth.get("transitive", 0),
            "osv_affected_deps_unknown": osv_depth.get("unknown", 0),
            "unique_osv_vulns": len(unique_osv),
            "unique_canonical_advisories": len(unique_canon),
        }
        for check_name, col_name in CHECK_COLUMNS:
            val = sc.checks.get(check_name)
            item[f"root_{col_name}"] = "" if val is None else val
        summary_rows.append(item)
    return summary_rows


def compute_shared_weak_points(
    dep_rows: list[DependencyRiskRow],
    thresholds: Thresholds,
) -> list[dict]:
    """Group dependencies by canonical upstream repo and flag high in-degree priorities.

    Constructive framing: highlights shared ecosystem maintenance priorities rather than
    singling out individual maintainers. Multiple versions inside one root repo count
    once toward in_degree_roots.
    """
    grouped: dict[str, list[DependencyRiskRow]] = defaultdict(list)
    for row in dep_rows:
        group_key = row.resolved_repo or f"{row.root_ecosystem}:{row.pkg_name}"
        grouped[group_key].append(row)

    results: list[dict] = []
    for upstream_id, rows in grouped.items():
        roots = sorted({r.root_repo for r in rows})
        in_degree = len(roots)
        if in_degree < thresholds.shared_min_in_degree:
            continue

        ecosystems = sorted({r.root_ecosystem for r in rows})
        versions = sorted({f"{r.pkg_name}@{r.pkg_version}" for r in rows})
        osv_affected_versions = sorted({f"{r.pkg_name}@{r.pkg_version}" for r in rows if r.osv_ids})
        osv_ids = sorted({vid for r in rows for vid in r.osv_ids})
        canon_ids = sorted({cid for r in rows for cid in r.canonical_advisories})

        known_depths = [r.depth for r in rows if r.depth is not None]
        min_depth = min(known_depths) if known_depths else None
        max_depth = max(known_depths) if known_depths else None

        # Best depth per distinct root repo so one root using a package both directly and
        # transitively is counted accurately.
        best_label_by_root: dict[str, str] = {}
        rank = {"direct": 0, "transitive": 1, "unknown": 2}
        for r in rows:
            prev = best_label_by_root.get(r.root_repo)
            if prev is None or rank[r.depth_label] < rank[prev]:
                best_label_by_root[r.root_repo] = r.depth_label
        depth_counts = Counter(best_label_by_root.values())

        scored_row = next((r for r in rows if r.scorecard_score is not None), None)
        score = scored_row.scorecard_score if scored_row else None
        vis_status = scored_row.visibility_status if scored_row else rows[0].visibility_status
        failing_checks = sorted({chk for r in rows for chk in r.failing_checks})

        is_low = score is not None and score < thresholds.dependency_low_score
        has_osv = bool(osv_ids)
        if is_low or has_osv:
            priority_tier = "high_priority_support"
        elif score is None:
            priority_tier = "visibility_gap"
        elif score < thresholds.root_good_score:
            priority_tier = "watch"
        else:
            priority_tier = "healthy"

        note_parts: list[str] = []
        if is_low:
            note_parts.append(
                f"low Scorecard ({score:.1f} < {thresholds.dependency_low_score:.1f})"
            )
        if has_osv:
            note_parts.append(
                f"{len(canon_ids)} canonical advisory(ies) across {len(osv_affected_versions)} pinned version(s)"
            )
        if score is None:
            note_parts.append(f"visibility gap ({vis_status})")
        if not note_parts:
            note_parts.append("healthy baseline checks")

        results.append(
            {
                "upstream_id": upstream_id,
                "is_mapped_repo": str(upstream_id.startswith("github.com/")).lower(),
                "in_degree_roots": in_degree,
                "ecosystems": ";".join(ecosystems),
                "root_repos": ";".join(roots),
                "min_depth": "" if min_depth is None else min_depth,
                "max_depth": "" if max_depth is None else max_depth,
                "direct_roots": depth_counts.get("direct", 0),
                "transitive_roots": depth_counts.get("transitive", 0),
                "unknown_depth_roots": depth_counts.get("unknown", 0),
                "versions_seen": ";".join(versions),
                "osv_affected_versions": ";".join(osv_affected_versions),
                "visibility_status": vis_status,
                "scorecard_score": "" if score is None else score,
                "osv_count": len(osv_ids),
                "canonical_advisory_count": len(canon_ids),
                "canonical_advisories": ";".join(canon_ids),
                "priority_tier": priority_tier,
                "failing_checks": ";".join(failing_checks),
                "support_note": "; ".join(note_parts),
            }
        )

    tier_order = {
        "high_priority_support": 0,
        "watch": 1,
        "visibility_gap": 2,
        "healthy": 3,
    }
    results.sort(
        key=lambda x: (
            tier_order.get(x["priority_tier"], 9),
            -x["in_degree_roots"],
            -x["canonical_advisory_count"],
            float(x["scorecard_score"]) if x["scorecard_score"] != "" else 99.0,
            x["upstream_id"],
        )
    )
    return results


def compute_check_failure_rates(
    dep_rows: list[DependencyRiskRow],
    check_fail_score: int,
) -> dict[str, list[dict]]:
    """Compute per-check failure rates by ecosystem on unique scored upstream repos.

    OpenSSF Scorecard uses -1 for inconclusive / N/A checks. Those are counted
    separately under 'inconclusive_count' and excluded from failure-rate denominators.
    """
    unique_repos_by_eco: dict[str, dict[str, dict[str, int]]] = defaultdict(dict)
    for row in dep_rows:
        if row.visibility_status != "scored" or not row.resolved_repo or not row.checks:
            continue
        unique_repos_by_eco[row.root_ecosystem][row.resolved_repo] = row.checks
        unique_repos_by_eco["all"][row.resolved_repo] = row.checks

    output: dict[str, list[dict]] = {}
    for eco, repo_checks in sorted(unique_repos_by_eco.items()):
        evaluated: Counter[str] = Counter()
        failing: Counter[str] = Counter()
        inconclusive: Counter[str] = Counter()
        totals: Counter[str] = Counter()

        for checks in repo_checks.values():
            for cname, val in checks.items():
                if val < 0:
                    inconclusive[cname] += 1
                    continue
                evaluated[cname] += 1
                totals[cname] += val
                if val < check_fail_score:
                    failing[cname] += 1

        stats = []
        for cname in sorted(set(evaluated) | set(inconclusive)):
            ev = evaluated[cname]
            fa = failing[cname]
            stats.append(
                {
                    "check": cname,
                    "evaluated_repos": ev,
                    "failing_repos": fa,
                    "inconclusive_repos": inconclusive[cname],
                    "fail_rate_pct": _pct(fa, ev),
                    "mean_score": round(totals[cname] / ev, 2) if ev > 0 else None,
                }
            )
        stats.sort(key=lambda x: (-x["fail_rate_pct"], -x["failing_repos"], x["check"]))
        output[eco] = stats
    return output


def build_analysis_summary(
    root_meta: list[dict],
    root_summary_rows: list[dict],
    dep_rows: list[DependencyRiskRow],
    shared_rows: list[dict],
    thresholds: Thresholds,
    metadata: dict,
) -> dict:
    """Build machine-readable summary answering BEAR's 3 core questions."""
    total_edges = len(dep_rows)
    vis_counts = Counter(r.visibility_status for r in dep_rows)
    depth_counts = Counter(r.depth_label for r in dep_rows)

    unique_dep_repos = sorted({r.resolved_repo for r in dep_rows if r.resolved_repo})
    unique_scored_repos = sorted(
        {r.resolved_repo for r in dep_rows if r.visibility_status == "scored" and r.resolved_repo}
    )

    good_roots = [r for r in root_summary_rows if r["is_good_root"] == "true"]
    good_with_low = [r for r in good_roots if r["low_score_deps_total"] > 0]
    good_with_osv = [r for r in good_roots if r["osv_affected_deps_total"] > 0]
    good_with_low_trans = [r for r in good_roots if r["low_score_deps_transitive"] > 0]
    good_with_osv_trans = [r for r in good_roots if r["osv_affected_deps_transitive"] > 0]

    eco_vis: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for r in dep_rows:
        eco_vis[r.root_ecosystem][r.visibility_status] += 1

    check_rates = compute_check_failure_rates(dep_rows, thresholds.check_fail_score)

    root_checks_summary: dict[str, dict] = {}
    for meta in root_meta:
        sc: ScorecardResult = meta["scorecard"]
        for cname, val in sc.checks.items():
            entry = root_checks_summary.setdefault(
                cname, {"evaluated": 0, "failing": 0, "inconclusive": 0}
            )
            if val < 0:
                entry["inconclusive"] += 1
            else:
                entry["evaluated"] += 1
                if val < thresholds.check_fail_score:
                    entry["failing"] += 1

    high_priority_shared = [r for r in shared_rows if r["priority_tier"] == "high_priority_support"]
    visibility_gap_shared = [r for r in shared_rows if r["priority_tier"] == "visibility_gap"]

    return {
        "metadata": metadata,
        "thresholds": {
            "root_good_score": thresholds.root_good_score,
            "dependency_low_score": thresholds.dependency_low_score,
            "check_fail_score": thresholds.check_fail_score,
            "shared_min_in_degree": thresholds.shared_min_in_degree,
        },
        "overview": {
            "root_repos_count": len(root_summary_rows),
            "dependency_occurrences": total_edges,
            "unique_packages": len(
                {(r.root_ecosystem, r.pkg_name, r.pkg_version) for r in dep_rows}
            ),
            "unique_mapped_github_repos": len(unique_dep_repos),
            "unique_scored_github_repos": len(unique_scored_repos),
            "depth_breakdown": dict(depth_counts),
            "visibility_breakdown": dict(vis_counts),
            "visibility_gap_count": total_edges - vis_counts.get("scored", 0),
            "visibility_gap_pct": _pct(total_edges - vis_counts.get("scored", 0), total_edges),
            "visibility_by_ecosystem": {k: dict(v) for k, v in sorted(eco_vis.items())},
            "unique_osv_vuln_ids": len({vid for r in dep_rows for vid in r.osv_ids}),
            "unique_canonical_advisories": len(
                {cid for r in dep_rows for cid in r.canonical_advisories}
            ),
        },
        "q1_common_security_gaps": {
            "dependency_check_failure_rates": check_rates,
            "root_check_counts": dict(sorted(root_checks_summary.items())),
        },
        "q2_hidden_dependency_risk": {
            "good_root_threshold": thresholds.root_good_score,
            "dependency_low_threshold": thresholds.dependency_low_score,
            "good_roots_count": len(good_roots),
            "good_roots_with_low_score_dep": len(good_with_low),
            "good_roots_with_low_score_dep_pct": _pct(len(good_with_low), len(good_roots)),
            "good_roots_with_transitive_low_score_dep": len(good_with_low_trans),
            "good_roots_with_osv_dep": len(good_with_osv),
            "good_roots_with_osv_dep_pct": _pct(len(good_with_osv), len(good_roots)),
            "good_roots_with_transitive_osv_dep": len(good_with_osv_trans),
            "roots": [
                {
                    "repo": r["repo"],
                    "ecosystem": r["ecosystem"],
                    "scorecard_score": r["scorecard_score"],
                    "is_good_root": r["is_good_root"] == "true",
                    "low_score_deps_total": r["low_score_deps_total"],
                    "low_score_deps_direct": r["low_score_deps_direct"],
                    "low_score_deps_transitive": r["low_score_deps_transitive"],
                    "osv_affected_deps_total": r["osv_affected_deps_total"],
                    "osv_affected_deps_direct": r["osv_affected_deps_direct"],
                    "osv_affected_deps_transitive": r["osv_affected_deps_transitive"],
                }
                for r in root_summary_rows
            ],
        },
        "q3_shared_weak_points": {
            "total_shared_upstreams": len(shared_rows),
            "high_priority_support_count": len(high_priority_shared),
            "visibility_gap_shared_count": len(visibility_gap_shared),
            "top_high_priority": high_priority_shared[:15],
        },
    }
