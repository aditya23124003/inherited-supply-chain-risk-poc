"""Command-line interface for the BEAR inherited supply-chain risk PoC."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path

from .config import load_config
from .pipeline import run_pipeline


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bear-poc",
        description="Measure inherited supply-chain risk using Syft, Deps.dev, Scorecard, and OSV.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_cmd = sub.add_parser("run", help="Run the full end-to-end pipeline.")
    run_cmd.add_argument(
        "--config",
        type=Path,
        default=Path("config/sample_repos.yaml"),
        help="Path to YAML config file (default: config/sample_repos.yaml).",
    )
    run_cmd.add_argument(
        "--refresh-repos",
        action="store_true",
        help="Re-clone sample repos instead of reusing /tmp/bear_repos.",
    )
    run_cmd.add_argument(
        "--refresh-sboms",
        action="store_true",
        help="Regenerate Syft SBOMs even if cached files already exist.",
    )
    run_cmd.add_argument(
        "--skip-plot",
        action="store_true",
        help="Skip generating reports/inherited_risk_summary.png.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "run":
        cfg = load_config(args.config)
        run_pipeline(
            cfg,
            refresh_repos=args.refresh_repos,
            refresh_sboms=args.refresh_sboms,
            skip_plot=args.skip_plot,
        )
        return 0
    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
