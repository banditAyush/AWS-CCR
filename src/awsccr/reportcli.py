"""`awsccr report-html`: self-contained HTML executive report from a run (D-083).

Reads local output only, no AWS. Built from a RAW run, so it carries real identifiers
(a client deliverable, like the Excel tracker export).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from awsccr import engagement as eng_mod
from awsccr.reporting.html_report import DEFAULT_NAME, ReportExistsError, write_report_html
from awsccr.reporting.runio import load_run


class ReportCliError(Exception):
    pass


def export_name(run_dir: Path) -> str:
    return f"executive_report_{run_dir.name}.html"


def resolve(args: argparse.Namespace) -> tuple[Path, Path]:
    """(run_dir, out) from the command line."""
    eng = eng_mod.load(Path(args.engagement)) if args.engagement else None
    if args.run:
        run_dir = Path(args.run)
    elif eng is not None:
        latest = eng.latest_run()
        if latest is None:
            raise ReportCliError("the engagement has no runs")
        run_dir = latest
    else:
        raise ReportCliError("give --run or --engagement")
    if args.out:
        out = Path(args.out)
    elif eng is not None:
        out = eng.path("exports") / export_name(run_dir)
    else:
        out = run_dir / DEFAULT_NAME
    return run_dir, out


def cmd_report_html(args: argparse.Namespace) -> int:
    try:
        run_dir, out = resolve(args)
        path = write_report_html(load_run(run_dir), out, title=args.title, force=args.force)
    except (ReportCliError, ReportExistsError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"report: {path}")
    print("note: contains real identifiers; open it in a browser and use Print -> Save as PDF")
    return 0


def register(sub: Any) -> None:
    p = sub.add_parser(
        "report-html", help="write a self-contained HTML executive report from a run"
    )
    p.add_argument("--run", help="run directory (contains summary.json)")
    p.add_argument(
        "--engagement",
        help="engagement folder: uses its latest raw run and writes into its exports/",
    )
    p.add_argument("--out", help="report path (default: <run>/executive_report.html)")
    p.add_argument("--title", help="report title (default: 'AWS Configuration Review: <client>')")
    p.add_argument("--force", action="store_true", help="overwrite an existing report")
    p.set_defaults(func=cmd_report_html)
