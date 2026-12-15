"""Static matplotlib visualization for the BEAR inherited-risk sample run."""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import Patch

from .config import Thresholds


def generate_summary_plot(
    root_summary_rows: list[dict],
    shared_rows: list[dict],
    analysis_summary: dict,
    thresholds: Thresholds,
    output_path: Path,
) -> Path:
    """Render a clean 2x2 summary dashboard to output_path."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update(
        {
            "font.size": 9,
            "axes.titlesize": 10.5,
            "axes.titleweight": "bold",
            "axes.edgecolor": "#cbd5e1",
            "axes.linewidth": 0.8,
        }
    )

    fig, axes = plt.subplots(2, 2, figsize=(13.8, 10.6), dpi=150)
    fig.patch.set_facecolor("#ffffff")

    # --- Panel A: Inherited low-score & OSV deps per root (by depth) ---
    ax_a = axes[0, 0]
    ordered = sorted(
        root_summary_rows,
        key=lambda r: float(r["scorecard_score"]) if r["scorecard_score"] != "" else -1.0,
    )
    labels = [
        f"{r['repo'].split('/')[1]} ({r['ecosystem']}, {r['scorecard_score']})" for r in ordered
    ]
    y = np.arange(len(ordered))
    h = 0.36
    low_d = np.array([r["low_score_deps_direct"] for r in ordered])
    low_t = np.array([r["low_score_deps_transitive"] for r in ordered])
    low_u = np.array([r["low_score_deps_unknown"] for r in ordered])
    osv_d = np.array([r["osv_affected_deps_direct"] for r in ordered])
    osv_t = np.array([r["osv_affected_deps_transitive"] for r in ordered])
    osv_u = np.array([r["osv_affected_deps_unknown"] for r in ordered])

    ax_a.barh(
        y + h / 2,
        low_d,
        h,
        color="#d97706",
        label=f"Low Scorecard (<{thresholds.dependency_low_score}) direct",
    )
    ax_a.barh(y + h / 2, low_t, h, left=low_d, color="#f59e0b", label="Low Scorecard transitive")
    ax_a.barh(
        y + h / 2,
        low_u,
        h,
        left=low_d + low_t,
        color="#fde68a",
        label="Low Scorecard unknown depth",
    )

    ax_a.barh(y - h / 2, osv_d, h, color="#b91c1c", label="OSV-affected direct")
    ax_a.barh(y - h / 2, osv_t, h, left=osv_d, color="#ef4444", label="OSV-affected transitive")
    ax_a.barh(
        y - h / 2, osv_u, h, left=osv_d + osv_t, color="#fca5a5", label="OSV-affected unknown depth"
    )

    ax_a.set_yticks(y)
    ax_a.set_yticklabels(labels)
    ax_a.set_xlabel("Dependency occurrences")
    ax_a.set_title("A. Inherited Risk by Root & Depth")
    ax_a.grid(axis="x", linestyle="--", alpha=0.35)
    ax_a.legend(
        loc="upper center",
        bbox_to_anchor=(0.48, -0.17),
        ncol=2,
        fontsize=7.4,
        frameon=False,
    )

    # --- Panel B: Scorecard check failure rates by ecosystem (heatmap) ---
    ax_b = axes[0, 1]
    rates = analysis_summary["q1_common_security_gaps"]["dependency_check_failure_rates"]
    all_checks = rates.get("all", [])
    ecos = [e for e in ("pypi", "npm", "go", "all") if e in rates]
    top_checks = [c["check"] for c in all_checks[:9]]

    if top_checks and ecos:
        matrix = np.full((len(top_checks), len(ecos)), np.nan)
        annot: list[list[str]] = []
        lookup = {e: {c["check"]: c for c in rates[e]} for e in ecos}
        for i, chk in enumerate(top_checks):
            row_txt = []
            for j, eco in enumerate(ecos):
                entry = lookup[eco].get(chk)
                if entry and entry["evaluated_repos"] > 0:
                    matrix[i, j] = entry["fail_rate_pct"]
                    row_txt.append(f"{entry['fail_rate_pct']:.0f}%\n(n={entry['evaluated_repos']})")
                else:
                    row_txt.append("N/A")
            annot.append(row_txt)

        im = ax_b.imshow(matrix, cmap="YlOrRd", vmin=0, vmax=100, aspect="auto")
        ax_b.set_xticks(np.arange(len(ecos)))
        ax_b.set_xticklabels([e.upper() if e != "all" else "ALL" for e in ecos])
        ax_b.set_yticks(np.arange(len(top_checks)))
        ax_b.set_yticklabels(top_checks)
        for i in range(len(top_checks)):
            for j in range(len(ecos)):
                val = matrix[i, j]
                txt_color = "#ffffff" if not np.isnan(val) and val >= 62 else "#1e293b"
                ax_b.text(
                    j, i, annot[i][j], ha="center", va="center", color=txt_color, fontsize=7.5
                )
        cbar = fig.colorbar(im, ax=ax_b, fraction=0.046, pad=0.04)
        cbar.set_label(f"% failing (score < {thresholds.check_fail_score}, excl. -1)", fontsize=8)
    else:
        ax_b.text(0.5, 0.5, "No scored dependency checks", ha="center", va="center")
    ax_b.set_title("B. Top Failing Scorecard Checks (Unique Deps)")

    # --- Panel C: Visibility gap breakdown by ecosystem ---
    ax_c = axes[1, 0]
    eco_vis = analysis_summary["overview"]["visibility_by_ecosystem"]
    vis_ecos = list(eco_vis.keys())
    vis_order = [
        ("scored", "Scored", "#15803d"),
        ("no_scorecard", "GitHub repo, no Scorecard", "#eab308"),
        ("non_github_repo", "Non-GitHub host", "#6366f1"),
        ("no_repo_mapping", "No source repo mapping", "#64748b"),
        ("api_error", "API error", "#dc2626"),
    ]
    if vis_ecos:
        x = np.arange(len(vis_ecos))
        bottom = np.zeros(len(vis_ecos))
        for key, label, color in vis_order:
            vals = []
            for eco in vis_ecos:
                total = sum(eco_vis[eco].values()) or 1
                vals.append(100.0 * eco_vis[eco].get(key, 0) / total)
            arr = np.array(vals)
            ax_c.bar(x, arr, bottom=bottom, width=0.58, label=label, color=color)
            bottom += arr
        ax_c.set_xticks(x)
        ax_c.set_xticklabels([f"{e.upper()}\n(n={sum(eco_vis[e].values())})" for e in vis_ecos])
        ax_c.set_ylim(0, 105)
        ax_c.set_ylabel("% of dependency occurrences")
        ax_c.grid(axis="y", linestyle="--", alpha=0.35)
        ax_c.legend(
            loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=2, fontsize=7.5, frameon=False
        )
    else:
        ax_c.text(0.5, 0.5, "No dependency data", ha="center", va="center")
    ax_c.set_title("C. Visibility Coverage by Ecosystem")

    # --- Panel D: Top shared maintenance priorities ---
    ax_d = axes[1, 1]
    priorities = [r for r in shared_rows if r["priority_tier"] == "high_priority_support"][:10]
    if priorities:
        p_labels = [r["upstream_id"].replace("github.com/", "") for r in reversed(priorities)]
        in_deg = [r["in_degree_roots"] for r in reversed(priorities)]
        colors = [
            "#b91c1c" if r["canonical_advisory_count"] > 0 else "#d97706"
            for r in reversed(priorities)
        ]
        py = np.arange(len(priorities))
        ax_d.barh(py, in_deg, color=colors, height=0.62)
        for idx, r in enumerate(reversed(priorities)):
            tag_bits = []
            if r["scorecard_score"] != "":
                tag_bits.append(f"sc={r['scorecard_score']}")
            if r["canonical_advisory_count"] > 0:
                tag_bits.append(f"osv={r['canonical_advisory_count']}")
            ax_d.text(
                in_deg[idx] + 0.05,
                idx,
                " | ".join(tag_bits),
                va="center",
                fontsize=7.5,
                color="#1e293b",
            )
        ax_d.set_yticks(py)
        ax_d.set_yticklabels(p_labels, fontsize=8)
        ax_d.set_xlabel("Distinct root repos depending on upstream")
        ax_d.set_xlim(0, max(in_deg) + 1.2)
        ax_d.grid(axis="x", linestyle="--", alpha=0.35)
        ax_d.legend(
            handles=[
                Patch(facecolor="#b91c1c", label="OSV advisory hit (pinned version)"),
                Patch(
                    facecolor="#d97706",
                    label=f"Low Scorecard (<{thresholds.dependency_low_score})",
                ),
            ],
            loc="upper center",
            bbox_to_anchor=(0.5, -0.17),
            ncol=2,
            fontsize=7.5,
            frameon=False,
        )
    else:
        ax_d.text(
            0.5, 0.5, "No shared high-priority items (in_degree >= 2)", ha="center", va="center"
        )
    ax_d.set_title("D. Shared Ecosystem Maintenance Priorities")

    ov = analysis_summary["overview"]
    fig.suptitle(
        f"BEAR PoC: Inherited Supply-Chain Risk Across {ov['root_repos_count']} Repos "
        f"({ov['dependency_occurrences']} dep occurrences, {ov['visibility_gap_pct']}% visibility gap)",
        fontsize=12.5,
        fontweight="bold",
        y=0.985,
    )
    fig.tight_layout(rect=[0, 0.03, 1, 0.955], h_pad=3.6, w_pad=2.4)
    fig.savefig(output_path, dpi=150)
    plt.close(fig)
    return output_path
