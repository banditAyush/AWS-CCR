"""`awsccr ai ...`: structured mode on any model backend (D-062).

Kept apart from `awsccr agent` (the `./ccr` commands) so that Claude Code agents in an
engagement folder cannot call other models or see their API keys.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from awsccr import engagement as eng_mod
from awsccr.agents.backends import BackendError, load_backends
from awsccr.agents.runner import (
    STAGE_ROLE,
    ItemResult,
    RunnerError,
    allowed_cloud_backends,
    backends_path,
    run_stage,
)


def _engagement(args: argparse.Namespace) -> eng_mod.Engagement:
    return eng_mod.load(Path(args.engagement or "."))


def cmd_backends(args: argparse.Namespace) -> int:
    eng = _engagement(args)
    conf = load_backends(backends_path(eng))
    allowed = set(allowed_cloud_backends(eng))
    defaults = {name: [s for s, n in conf.defaults.items() if n == name] for name in conf.backends}
    print(f"{'name':<14} {'type':<18} {'where':<6} {'allowed':<8} {'default for':<16} model")
    for name, cfg in conf.backends.items():
        ok = "yes" if cfg.data_location == "local" or name in allowed else "no"
        print(
            f"{name:<14} {cfg.type:<18} {cfg.data_location:<6} {ok:<8} "
            f"{','.join(defaults[name]) or '-':<16} {cfg.model or '-'}"
        )
    return 0


def cmd_allow(args: argparse.Namespace) -> int:
    eng = _engagement(args)
    conf = load_backends(backends_path(eng))
    if args.name not in conf.backends:
        raise RunnerError(f"unknown backend {args.name!r}")
    allowed = [n for n in allowed_cloud_backends(eng) if n != args.name]
    if not args.revoke:
        allowed.append(args.name)
    eng.save_meta(allowed_cloud_backends=sorted(allowed))
    print(f"allowed cloud backends: {', '.join(sorted(allowed)) or 'none'}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    eng = _engagement(args)

    def progress(result: ItemResult, n: int, total: int) -> None:
        state = "ok" if result.ok else "FAILED"
        print(f"[{n}/{total}] {result.check_id:<13} {state} after {result.attempts} attempt(s)")
        for problem in result.problems:
            print(f"    problem: {problem}")

    checks = [c for c in (args.checks or "").split(",") if c.strip()] or None
    results = run_stage(
        eng,
        args.stage,
        args.backend,
        checks=checks,
        redo=args.redo,
        on_item=progress,
        include_muted=args.include_muted,
    )
    if not results:
        print("nothing to do for this stage")
        return 0
    failed = [r.check_id for r in results if not r.ok]
    print(f"{len(results) - len(failed)}/{len(results)} written; transcripts in work/transcripts/")
    if failed:
        print(f"failed: {', '.join(failed)} (re-run with --checks, or try another backend)")
    return 0 if not failed else 1


def register(sub: Any) -> None:
    ai = sub.add_parser("ai", help="run agent roles on any model backend (structured mode)")
    ai.add_argument("--engagement", help="engagement folder (default: current folder)")
    asub = ai.add_subparsers(dest="ai_command", required=True)
    p = asub.add_parser("backends", help="list configured model backends")
    p.set_defaults(func=_wrap(cmd_backends))
    p = asub.add_parser("allow", help="allow a cloud backend for this engagement")
    p.add_argument("name")
    p.add_argument("--revoke", action="store_true", help="remove the permission instead")
    p.set_defaults(func=_wrap(cmd_allow))
    p = asub.add_parser("run", help="run one stage (triage, write or qa) on a backend")
    p.add_argument("--stage", required=True, choices=list(STAGE_ROLE))
    p.add_argument("--backend", help="backend name (default: the stage default)")
    p.add_argument("--checks", help="comma-separated check IDs (default: all pending)")
    p.add_argument("--redo", action="store_true", help="redo items that already have output")
    p.add_argument(
        "--include-muted",
        action="store_true",
        help="triage: also include checks whose vulnerable resources are all accepted risks",
    )
    p.set_defaults(func=_wrap(cmd_run))


def _wrap(func: Any) -> Any:
    def run(args: argparse.Namespace) -> int:
        try:
            rc: int = func(args)
            return rc
        except (RunnerError, BackendError, eng_mod.EngagementError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    return run
