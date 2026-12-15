"""Unit tests for mocked API clients, OSV parsing, visibility gaps, and shared weak points."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from bear_poc.analysis import (
    build_analysis_summary,
    build_root_summary_rows,
    compute_check_failure_rates,
    compute_shared_weak_points,
)
from bear_poc.clients import (
    DepsDevClient,
    OsvClient,
    ScorecardClient,
    build_alias_groups,
    parse_osv_batch_response,
)
from bear_poc.config import Thresholds
from bear_poc.http_cache import CachedHTTPClient
from bear_poc.models import DependencyRiskRow, PackageKey, ScorecardResult


def _make_row(**overrides: object) -> DependencyRiskRow:
    base: dict[str, object] = {
        "root_repo": "org/app-a",
        "root_ecosystem": "pypi",
        "pkg_name": "libfoo",
        "pkg_version": "1.0.0",
        "depth": 1,
        "depth_label": "direct",
        "resolved_repo": "github.com/vendor/libfoo",
        "non_github_host": None,
        "repo_source": "deps.dev",
        "visibility_status": "scored",
        "scorecard_score": 4.2,
        "scorecard_date": "2026-11-30",
        "is_low_score": True,
        "osv_ids": [],
        "canonical_advisories": [],
        "checks": {"Maintained": 2, "Vulnerabilities": 10, "Security-Policy": -1},
        "failing_checks": ["Maintained"],
        "locations": ["/uv.lock"],
    }
    base.update(overrides)
    return DependencyRiskRow(**base)  # type: ignore[arg-type]


def test_http_cache_caches_200_and_404_but_not_500(tmp_path: Path) -> None:
    calls = {"ok": 0, "missing": 0, "err": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/ok":
            calls["ok"] += 1
            return httpx.Response(200, json={"score": 7.5})
        if request.url.path == "/missing":
            calls["missing"] += 1
            return httpx.Response(404)
        calls["err"] += 1
        return httpx.Response(500)

    transport = httpx.MockTransport(handler)
    with (
        httpx.Client(transport=transport) as raw_client,
        CachedHTTPClient(
            tmp_path / "cache",
            max_retries=1,
            host_min_intervals={"example.test": 0.0},
            client=raw_client,
        ) as http,
    ):
        assert http.get_json("ns", "https://example.test/ok")[0] == 200
        assert http.get_json("ns", "https://example.test/ok")[0] == 200
        assert http.get_json("ns", "https://example.test/missing")[0] == 404
        assert http.get_json("ns", "https://example.test/missing")[0] == 404
        assert http.get_json("ns", "https://example.test/err")[0] == 500
        assert http.get_json("ns", "https://example.test/err")[0] == 500

    assert calls["ok"] == 1
    assert calls["missing"] == 1
    assert calls["err"] == 4  # 2 attempts per uncached call (max_retries=1)


def test_osv_batch_pagination_and_alias_deduplication(tmp_path: Path) -> None:
    pkg = PackageKey("pypi", "requests", "2.31.0")
    raw_resp = {
        "results": [
            {
                "vulns": [{"id": "GHSA-aaaa-bbbb-cccc"}],
                "next_page_token": "tok-2",
            }
        ]
    }
    hits, followups = parse_osv_batch_response([pkg], raw_resp)
    assert hits == {pkg: ["GHSA-aaaa-bbbb-cccc"]}
    assert followups == [(pkg, "tok-2")]

    # Full client pagination flow via MockTransport.
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        q = body["queries"][0]
        if "page_token" not in q:
            return httpx.Response(
                200,
                json={"results": [{"vulns": [{"id": "GHSA-1111"}], "next_page_token": "p2"}]},
            )
        return httpx.Response(200, json={"results": [{"vulns": [{"id": "PYSEC-2026-1"}]}]})

    with (
        httpx.Client(transport=httpx.MockTransport(handler)) as raw_client,
        CachedHTTPClient(
            tmp_path / "cache",
            host_min_intervals={"api.osv.dev": 0.0},
            client=raw_client,
        ) as http,
    ):
        osv = OsvClient(http, batch_size=10)
        res, failed = osv.query_batch([pkg])

    assert not failed
    assert res[pkg] == ["GHSA-1111", "PYSEC-2026-1"]

    alias_map = build_alias_groups(
        {
            "GHSA-1111": ["CVE-2026-9999", "PYSEC-2026-1"],
            "PYSEC-2026-1": ["CVE-2026-9999"],
            "GHSA-2222": [],
        }
    )
    assert alias_map["GHSA-1111"] == "CVE-2026-9999"
    assert alias_map["PYSEC-2026-1"] == "CVE-2026-9999"
    assert alias_map["GHSA-2222"] == "GHSA-2222"


def test_depsdev_and_scorecard_clients(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if "pypi/packages/requests/versions/2.31.0" in path:
            return httpx.Response(
                200,
                json={
                    "relatedProjects": [
                        {
                            "projectKey": {"id": "github.com/PSF/requests"},
                            "relationType": "SOURCE_REPO",
                        }
                    ]
                },
            )
        if "npm/packages/gitlab-pkg/versions/1.0.0" in path:
            return httpx.Response(
                200,
                json={"links": [{"label": "SOURCE_REPO", "url": "https://gitlab.com/team/pkg"}]},
            )
        if "go/packages/github.com%2Ffoo%2Fbar/versions/v1.0.0" in path:
            return httpx.Response(404)
        if request.url.host == "api.scorecard.dev":
            if "missing" in path:
                return httpx.Response(404)
            return httpx.Response(
                200,
                json={
                    "score": 7.2,
                    "date": "2026-11-30",
                    "checks": [
                        {"name": "Maintained", "score": 10},
                        {"name": "Security-Policy", "score": -1},
                    ],
                },
            )
        return httpx.Response(404)

    with (
        httpx.Client(transport=httpx.MockTransport(handler)) as raw_client,
        CachedHTTPClient(
            tmp_path / "cache",
            host_min_intervals={"api.deps.dev": 0.0, "api.scorecard.dev": 0.0},
            client=raw_client,
        ) as http,
    ):
        dd = DepsDevClient(http)
        sc = ScorecardClient(http)

        r1 = dd.get_version_repo(PackageKey("pypi", "requests", "2.31.0"))
        assert (r1.canonical_repo, r1.source) == ("github.com/psf/requests", "deps.dev")

        r2 = dd.get_version_repo(PackageKey("npm", "gitlab-pkg", "1.0.0"))
        assert (r2.canonical_repo, r2.non_github_host, r2.source) == (
            None,
            "gitlab.com",
            "non_github",
        )

        r3 = dd.get_version_repo(PackageKey("go", "github.com/foo/bar", "v1.0.0"))
        assert (r3.canonical_repo, r3.source) == ("github.com/foo/bar", "go_module_path")

        s_ok = sc.get_scorecard("github.com/psf/requests")
        assert s_ok.status == "ok" and s_ok.score == 7.2 and s_ok.checks["Security-Policy"] == -1
        s_404 = sc.get_scorecard("github.com/owner/missing")
        assert s_404.status == "no_scorecard" and s_404.score is None


def test_visibility_gaps_check_rates_and_shared_weak_points() -> None:
    thresholds = Thresholds(
        root_good_score=6.5,
        dependency_low_score=5.0,
        check_fail_score=5,
        shared_min_in_degree=2,
    )
    rows = [
        # Two versions of libfoo in app-a MUST count once toward in_degree_roots.
        _make_row(root_repo="org/app-a", pkg_version="1.0.0", depth=1, depth_label="direct"),
        _make_row(root_repo="org/app-a", pkg_version="1.1.0", depth=2, depth_label="transitive"),
        # app-b also depends on libfoo transitively with an OSV hit.
        _make_row(
            root_repo="org/app-b",
            root_ecosystem="pypi",
            pkg_version="1.0.0",
            depth=2,
            depth_label="transitive",
            osv_ids=["GHSA-1", "PYSEC-1"],
            canonical_advisories=["CVE-2026-1"],
        ),
        # Visibility gap: missing Scorecard must never be treated as score 0 / low_score.
        _make_row(
            root_repo="org/app-a",
            pkg_name="unscored",
            resolved_repo="github.com/vendor/unscored",
            visibility_status="no_scorecard",
            scorecard_score=None,
            is_low_score=None,
            checks={},
            failing_checks=[],
        ),
        _make_row(
            root_repo="org/app-b",
            pkg_name="unscored",
            resolved_repo="github.com/vendor/unscored",
            visibility_status="no_scorecard",
            scorecard_score=None,
            is_low_score=None,
            checks={},
            failing_checks=[],
        ),
        # Non-GitHub host gap.
        _make_row(
            root_repo="org/app-a",
            pkg_name="glpkg",
            resolved_repo=None,
            non_github_host="gitlab.com",
            repo_source="non_github",
            visibility_status="non_github_repo",
            scorecard_score=None,
            is_low_score=None,
            checks={},
            failing_checks=[],
        ),
    ]

    root_meta = [
        {
            "repo": "org/app-a",
            "ecosystem": "pypi",
            "commit_sha": "abcdef1234567890",
            "manifest_hint": "uv.lock",
            "scorecard": ScorecardResult(
                repo="github.com/org/app-a", status="ok", score=7.5, date="2026-11-30"
            ),
        },
        {
            "repo": "org/app-b",
            "ecosystem": "pypi",
            "commit_sha": "1234567890abcdef",
            "manifest_hint": "uv.lock",
            "scorecard": ScorecardResult(
                repo="github.com/org/app-b", status="ok", score=7.0, date="2026-11-30"
            ),
        },
    ]

    root_summary = build_root_summary_rows(root_meta, rows, thresholds)
    app_a = next(r for r in root_summary if r["repo"] == "org/app-a")
    assert app_a["total_deps"] == 4
    assert app_a["scored_deps"] == 2
    assert app_a["visibility_gap_count"] == 2
    assert app_a["visibility_gap_pct"] == 50.0
    assert app_a["gap_no_scorecard"] == 1
    assert app_a["gap_non_github"] == 1
    # Only the two scored libfoo rows are counted as low_score (never the missing-Scorecard rows).
    assert app_a["low_score_deps_total"] == 2

    rates = compute_check_failure_rates(rows, check_fail_score=5)["all"]
    sec_policy = next(c for c in rates if c["check"] == "Security-Policy")
    assert sec_policy["evaluated_repos"] == 0
    assert sec_policy["inconclusive_repos"] == 1
    assert sec_policy["fail_rate_pct"] == 0.0
    maintained = next(c for c in rates if c["check"] == "Maintained")
    assert maintained["evaluated_repos"] == 1
    assert maintained["failing_repos"] == 1
    assert maintained["fail_rate_pct"] == 100.0

    shared = compute_shared_weak_points(rows, thresholds)
    assert len(shared) == 2
    libfoo = shared[0]
    assert libfoo["upstream_id"] == "github.com/vendor/libfoo"
    assert libfoo["in_degree_roots"] == 2
    assert libfoo["direct_roots"] == 1
    assert libfoo["transitive_roots"] == 1
    assert libfoo["priority_tier"] == "high_priority_support"
    assert libfoo["canonical_advisory_count"] == 1
    assert shared[1]["priority_tier"] == "visibility_gap"

    summary = build_analysis_summary(root_meta, root_summary, rows, shared, thresholds, metadata={})
    assert summary["overview"]["visibility_gap_count"] == 3
    assert summary["q2_hidden_dependency_risk"]["good_roots_with_low_score_dep"] == 2
    assert summary["q2_hidden_dependency_risk"]["good_roots_with_osv_dep"] == 1
