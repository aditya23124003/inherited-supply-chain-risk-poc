"""Unit tests for identifier normalization, manifest parsing, and dependency graph depth tagging."""

from __future__ import annotations

from pathlib import Path

from bear_poc.graph import build_dependency_graph
from bear_poc.models import (
    PackageKey,
    canonical_github_repo,
    go_module_github_repo,
    normalize_package_name,
    normalize_version,
    parse_purl,
)
from bear_poc.sbom import parse_direct_manifest_names


def test_parse_purl_across_ecosystems() -> None:
    assert parse_purl("pkg:pypi/Flask_Cors@4.0.0") == ("pypi", "flask-cors", "4.0.0")
    assert parse_purl("pkg:npm/%40babel/core@7.25.2?vcs_url=git") == (
        "npm",
        "@babel/core",
        "7.25.2",
    )
    assert parse_purl("pkg:npm/@types/node@22.0.0") == ("npm", "@types/node", "22.0.0")
    assert parse_purl("pkg:golang/golang.org/x/sys@0.25.0#subpkg") == (
        "go",
        "golang.org/x/sys",
        "v0.25.0",
    )
    assert parse_purl("pkg:cargo/serde@1.0.0") is None
    assert parse_purl("pkg:pypi/no-version") is None


def test_normalization_and_canonical_github_repo() -> None:
    assert normalize_package_name("pypi", "Typing_Extensions.Core") == "typing-extensions-core"
    assert normalize_version("go", "1.2.3") == "v1.2.3"
    assert normalize_version("go", "v1.2.3") == "v1.2.3"

    assert canonical_github_repo("https://github.com/PSF/Requests.git") == (
        "github.com/psf/requests",
        None,
    )
    assert canonical_github_repo("git+ssh://git@github.com/Org/Repo.git#readme") == (
        "github.com/org/repo",
        None,
    )
    assert canonical_github_repo("github.com/gorilla/mux/v2") == ("github.com/gorilla/mux", None)
    assert canonical_github_repo("https://github.com/sponsors/encode") == (None, None)
    assert canonical_github_repo("https://gitlab.com/example/proj") == (None, "gitlab.com")
    assert (
        go_module_github_repo("github.com/stretchr/testify/assert") == "github.com/stretchr/testify"
    )
    assert go_module_github_repo("golang.org/x/net") is None


def test_dependency_graph_depth_cycles_and_unlinked() -> None:
    a = PackageKey("pypi", "alpha", "1.0.0")
    b = PackageKey("pypi", "beta", "2.0.0")
    c = PackageKey("pypi", "gamma", "3.0.0")
    ind = PackageKey("go", "golang.org/x/sys", "v0.25.0")
    orphan = PackageKey("pypi", "orphan", "0.1.0")

    # Include a cycle (b <-> c), a go.mod // indirect module without exact hop edge,
    # and a genuinely unlinked package (orphan).
    _, depths = build_dependency_graph(
        root_id="root:demo/app",
        packages=[a, b, c, ind, orphan],
        direct_names={"alpha"},
        sbom_edges=[(a, b), (b, c), (c, b)],
        indirect_names={"golang.org/x/sys"},
    )

    assert depths[a] == (1, "direct")
    assert depths[b] == (2, "transitive")
    assert depths[c] == (3, "transitive")
    assert depths[ind] == (None, "transitive")
    assert depths[orphan] == (None, "unknown")


def test_dependency_graph_shortest_path_prefers_direct() -> None:
    a = PackageKey("npm", "a", "1.0.0")
    b = PackageKey("npm", "b", "1.0.0")

    # b is reachable both directly (depth 1) and transitively via a (depth 2).
    _, depths = build_dependency_graph(
        root_id="root:demo/js",
        packages=[a, b],
        direct_names={"a", "b"},
        depsdev_edges=[(a, b)],
    )
    assert depths[b] == (1, "direct")


def test_parse_direct_manifest_names(tmp_path: Path) -> None:
    # npm (runtime/optional only — devDependencies excluded to match Syft default)
    npm_dir = tmp_path / "npm"
    npm_dir.mkdir()
    (npm_dir / "package.json").write_text(
        '{"name":"demo","dependencies":{"axios":"^1.0.0"},"optionalDependencies":{"fsevents":"^2.3.0"},"devDependencies":{"@types/node":"^22.0.0"}}',
        encoding="utf-8",
    )
    assert parse_direct_manifest_names(npm_dir, "npm") == {"axios", "fsevents"}

    # go (skip // indirect)
    go_dir = tmp_path / "go"
    go_dir.mkdir()
    (go_dir / "go.mod").write_text(
        """module github.com/demo/app

go 1.22

require (
\tgithub.com/gin-gonic/gin v1.10.0
\tgolang.org/x/sys v0.25.0 // indirect
)
require github.com/spf13/cobra v1.8.1
""",
        encoding="utf-8",
    )
    assert parse_direct_manifest_names(go_dir, "go") == {
        "github.com/gin-gonic/gin",
        "github.com/spf13/cobra",
    }

    # pypi (pyproject dependency-groups + requirements.txt)
    py_dir = tmp_path / "py"
    py_dir.mkdir()
    (py_dir / "pyproject.toml").write_text(
        """[project]
name = "demo"
dependencies = ["Flask_Cors>=4.0", "click>=8"]

[dependency-groups]
dev = ["pytest>=8"]
""",
        encoding="utf-8",
    )
    (py_dir / "requirements-dev.txt").write_text(
        "-r base.txt\n# comment\nurllib3==2.2.0\n",
        encoding="utf-8",
    )
    assert parse_direct_manifest_names(py_dir, "pypi") == {
        "flask-cors",
        "click",
        "pytest",
        "urllib3",
    }
