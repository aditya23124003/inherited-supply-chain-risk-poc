"""Dependency graph builder and BFS depth tagger using networkx."""

from __future__ import annotations

from collections.abc import Iterable

import networkx as nx

from .models import PackageKey


def build_dependency_graph(
    root_id: str,
    packages: Iterable[PackageKey],
    direct_names: set[str],
    sbom_edges: Iterable[tuple[PackageKey, PackageKey]] = (),
    depsdev_edges: Iterable[tuple[PackageKey, PackageKey]] = (),
    indirect_names: set[str] | None = None,
) -> tuple[nx.DiGraph, dict[PackageKey, tuple[int | None, str]]]:
    """Build a directed dependency graph (cycles allowed) and compute shortest depth from root.

    Returns (graph, depths) where depths[pkg_key] = (depth_int_or_None, label).
    Labels:
      - "direct" when shortest path from root has length 1
      - "transitive" when shortest path from root has length >= 2, or when the
        manifest explicitly marks the package as indirect (e.g. go.mod '// indirect')
        without a resolved exact hop edge (depth remains None)
      - "unknown" when package is in the SBOM with no traceable edge path from root
    """
    pkg_list = list(packages)
    known_indirect = indirect_names or set()
    graph = nx.DiGraph()
    graph.add_node(root_id, kind="root")

    pkg_by_id: dict[str, PackageKey] = {}
    for pkg in pkg_list:
        pkg_by_id[pkg.id] = pkg
        graph.add_node(
            pkg.id, kind="package", ecosystem=pkg.ecosystem, name=pkg.name, version=pkg.version
        )
        if pkg.name in direct_names:
            graph.add_edge(root_id, pkg.id, source="manifest_direct")

    for src, dst in sbom_edges:
        if src != dst:
            graph.add_edge(src.id, dst.id, source="sbom")

    for src, dst in depsdev_edges:
        if src != dst:
            graph.add_edge(src.id, dst.id, source="deps.dev")

    distances = nx.single_source_shortest_path_length(graph, root_id)
    depths: dict[PackageKey, tuple[int | None, str]] = {}
    for pkg in pkg_list:
        dist = distances.get(pkg.id)
        if dist is None or dist <= 0:
            if pkg.name in known_indirect:
                depths[pkg] = (None, "transitive")
            else:
                depths[pkg] = (None, "unknown")
        elif dist == 1:
            depths[pkg] = (1, "direct")
        else:
            depths[pkg] = (int(dist), "transitive")

    return graph, depths
