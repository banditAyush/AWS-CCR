"""`awsccr diff`: retest diff between two runs (D-075). Reads local output only, no AWS."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from awsccr import engagement as eng_mod
from awsccr.reporting.diff import diff_runs, write_diff
from awsccr.reporting.runio import load_run


class DiffCliError(Exception):
    pass


def resolve(args: argparse.Namespace) -> tuple[Path, Path, Path]:
    """(base, head, out_dir) from the command line."""
    eng = eng_mod.load(Path(args.engagement)) if args.engagement else None
    if args.masked and eng is None:
        raise DiffCliError("--masked needs --engagement")
    if bool(args.base) != bool(args.head):
        raise DiffCliError("give both --base and --head, or neither (with --engagement)")
    if args.base:
        base, head = Path(args.base), Path(args.head)
    elif eng is not None:
        runs = eng.masked_runs() if args.masked else eng.runs()
        if len(runs) < 2:
            kind = "masked runs" if args.masked else "runs"
            raise DiffCliError(f"the engagement needs at least two {kind} to diff")
        base, head = runs[-2], runs[-1]
    else:
        raise DiffCliError("give --base and --head, or --engagement")
    if args.out:
        out = Path(args.out)
    elif eng is not None:
        out = eng.path("work") / "diffs" / f"{base.name}__{head.name}"
    else:
        out = head / f"diff_vs_{base.name}"
    return base, head, out


def cmd_diff(args: argparse.Namespace) -> int:
    try:
        base, head, out = resolve(args)
    except DiffCliError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    diff = diff_runs(load_run(base), load_run(head))
    write_diff(diff, out, force=args.force)
    for warning in diff.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    totals = diff.totals
    print("  ".join(f"{cls}: {n}" for cls, n in totals.items()))
    print(f"diff written: {out}")
    return 0


def register(sub: Any) -> None:
    p = sub.add_parser("diff", help="retest diff: what is new, fixed or still open between runs")
    p.add_argument("--base", help="earlier run directory (contains summary.json)")
    p.add_argument("--head", help="later run directory")
    p.add_argument(
        "--engagement", help="engagement folder: diff its latest run against the previous one"
    )
    p.add_argument("--masked", action="store_true", help="with --engagement: use masked runs")
    p.add_argument("--out", help="output folder (default: engagement work/diffs/ or the head run)")
    p.add_argument("--force", action="store_true", help="overwrite an existing diff")
    p.set_defaults(func=cmd_diff)
