"""Command-line interface: one command runs the whole experiment."""

from __future__ import annotations

import argparse
from pathlib import Path

from oops.analysis.plot import plot_results, summarize
from oops.harness.results import write_results
from oops.harness.runner import ATTACKS, run_trials


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oops",
        description="OOPS — Oracle-based Offensive Probing Suite",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run attack trials and write a CSV scoreboard")
    run_p.add_argument("--trials", type=int, default=5, help="Trials per attack/mode")
    run_p.add_argument("--seed-base", type=int, default=0, help="Base RNG seed")
    run_p.add_argument(
        "--attacks",
        nargs="+",
        choices=list(ATTACKS),
        default=list(ATTACKS),
        help="Subset of attacks to run",
    )
    run_p.add_argument(
        "--out",
        type=Path,
        default=Path("results/run.csv"),
        help="Output CSV path",
    )

    analyze_p = sub.add_parser("analyze", help="Plot charts from a results CSV")
    analyze_p.add_argument("--csv", type=Path, default=Path("results/run.csv"))
    analyze_p.add_argument("--outdir", type=Path, default=Path("results/figures"))

    exp_p = sub.add_parser("experiment", help="Run trials then generate charts")
    exp_p.add_argument("--trials", type=int, default=5)
    exp_p.add_argument("--seed-base", type=int, default=0)
    exp_p.add_argument("--attacks", nargs="+", choices=list(ATTACKS), default=list(ATTACKS))
    exp_p.add_argument("--out", type=Path, default=Path("results/run.csv"))
    exp_p.add_argument("--outdir", type=Path, default=Path("results/figures"))

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "run":
        results = run_trials(
            attacks=args.attacks, trials=args.trials, seed_base=args.seed_base
        )
        write_results(args.out, results)
        print(f"Wrote {len(results)} rows to {args.out}")
        print(summarize(args.out))
        return 0

    if args.command == "analyze":
        paths = plot_results(args.csv, args.outdir)
        print(summarize(args.csv))
        for path in paths:
            print(f"Wrote {path}")
        return 0

    if args.command == "experiment":
        results = run_trials(
            attacks=args.attacks, trials=args.trials, seed_base=args.seed_base
        )
        write_results(args.out, results)
        print(f"Wrote {len(results)} rows to {args.out}")
        print(summarize(args.out))
        paths = plot_results(args.out, args.outdir)
        for path in paths:
            print(f"Wrote {path}")
        return 0

    parser.error(f"unknown command {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
