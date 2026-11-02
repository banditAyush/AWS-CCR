"""Agent-facing commands (`awsccr agent ...`, wrapped as `ccr` in an engagement folder).

Every command reads the pseudonymised copy in ``masked/``; nothing here opens ``runs/`` or
``vault/`` except ``rerun``, which writes a new raw run and immediately masks it, printing
only masked information (D-058).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from awsccr import engagement as eng_mod
from awsccr.reporting.summary import STATUSES, by_service

SubParsers = "argparse._SubParsersAction[argparse.ArgumentParser]"


class AgentCliError(Exception):
    pass


def _engagement(args: argparse.Namespace) -> eng_mod.Engagement:
    return eng_mod.load(Path(args.engagement or "."))


def _masked_run(eng: eng_mod.Engagement) -> Path:
    run = eng.latest_masked()
    if run is None:
        raise AgentCliError("no masked run yet: a scan must finish (it is masked automatically)")
    return run


def _summary(run: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((run / "summary.json").read_text(encoding="utf-8"))
    return data


def _check_doc(run: Path, check_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    row = next((c for c in _summary(run)["checks"] if c["check_id"] == check_id.upper()), None)
    if row is None:
        raise AgentCliError(f"{check_id} is not in the latest masked run")
    doc = json.loads((run / row["output_path"] / "all_resources.json").read_text("utf-8"))
    return row, doc


# --------------------------------------------------------------------- commands


def cmd_status(args: argparse.Namespace) -> int:
    run = _masked_run(_engagement(args))
    data = _summary(run)
    checks = data["checks"]
    counts = Counter(c["status"] for c in checks)
    print(f"masked run: {run.name}  regions: {', '.join(data['run'].get('regions', [])) or '-'}")
    print("status: " + ", ".join(f"{s}={counts.get(s, 0)}" for s in STATUSES))
    print(f"{'service':<24} {'vuln':>4} {'err':>4} {'manual':>6} {'total':>5}")
    for row in by_service(checks):
        c = row["counts"]
        print(
            f"{row['service']:<24} {c['VULNERABLE']:>4} {c['ERROR']:>4} "
            f"{c['MANUAL_REVIEW']:>6} {row['total']:>5}"
        )
    return 0


def cmd_checks(args: argparse.Namespace) -> int:
    run = _masked_run(_engagement(args))
    order = {s: i for i, s in enumerate(STATUSES)}
    checks = sorted(_summary(run)["checks"], key=lambda c: (order[c["status"]], c["check_id"]))
    for c in checks:
        if args.status and c["status"] != args.status.upper():
            continue
        if args.service and c["service"].lower() != args.service.lower():
            continue
        print(
            f"{c['check_id']:<13} {c['status']:<15} {c['severity']:<13} "
            f"{c['resources_vulnerable']}/{c['resources_evaluated']:<5} {c['check_title']}"
            + _mute_marker(c)
        )
    return 0


def _mute_marker(row: dict[str, Any]) -> str:
    """MUTED when every vulnerable resource is an accepted risk (D-077)."""
    if row.get("fully_muted"):
        return "  [MUTED: accepted risk]"
    muted = row.get("resources_muted")
    return f"  [muted {muted}/{row.get('resources_vulnerable')}]" if muted else ""


def cmd_show(args: argparse.Namespace) -> int:
    from awsccr.agents.context import check_view

    try:
        view = check_view(_masked_run(_engagement(args)), args.check_id, args.all)
    except KeyError as exc:
        raise AgentCliError(f"{args.check_id} is not in the latest masked run") from exc
    print(json.dumps(view, indent=2, default=str))
    return 0


def cmd_rerun(args: argparse.Namespace) -> int:
    """Re-run checks with the scope the user confirmed in the UI; print masked status only."""
    from awsccr.core.catalog import default_catalog
    from awsccr.core.config import Target
    from awsccr.core.registry import discover
    from awsccr.core.runner import AccountTarget, execute
    from awsccr.core.session import open_session
    from awsccr.privacy.mask import mask_run
    from awsccr.reporting.output import write_run

    eng = _engagement(args)
    scope = eng.meta.get("scope") or {}
    if not scope.get("account_id"):
        raise AgentCliError("no confirmed scope: run the first scan from the UI")
    if scope.get("method") == "keys" or scope.get("mfa_serial"):
        raise AgentCliError("this engagement uses pasted keys or MFA: re-run from the UI")
    if scope.get("method") == "organization":
        raise AgentCliError("this engagement scans an AWS Organization: re-run from the UI")
    wanted = {c.strip().upper() for c in args.checks.split(",") if c.strip()}
    selected = [r for r in discover(default_catalog()) if r.entry.check_id in wanted]
    unknown = wanted - {r.entry.check_id for r in selected}
    if unknown:
        raise AgentCliError(f"unknown check IDs: {', '.join(sorted(unknown))}")
    target = Target(
        name=str(scope.get("profile") or "saved scope"),
        profile=scope.get("profile") or None,
        role_arn=scope.get("role_arn") or None,
        external_id=scope.get("external_id") or None,
    )
    session = open_session(target, home_region=scope.get("home_region") or "us-east-1")
    if session.account_id != str(scope["account_id"]):
        raise AgentCliError("the credentials now point at a different account: refusing")
    regions, skipped = session.resolve_regions(scope.get("regions") or "all")
    result = execute(
        selected,
        [AccountTarget(session, regions, skipped)],
        client=eng.client,
        config=eng.checks_config(),
        global_home_region=session.home_region,
        post=eng.post_options(),
    )
    run = write_run(result, eng.path("runs"))
    masked = mask_run(run, eng.path("masked"), eng.path("vault") / "token_map.json")
    if masked.problems:
        raise AgentCliError("masking verification failed: tell the user; do not read the run")
    print(f"re-ran {len(selected)} check(s); masked run: {masked.masked_dir.name}")
    for o in result.outcomes:
        print(f"{o.entry.check_id:<13} {o.status.value}")
    return 0


def cmd_repro(args: argparse.Namespace) -> int:
    from awsccr.agents.repro import fill, load

    commands = load().get(args.check_id.upper())
    if not commands:
        raise AgentCliError(f"no reproduction commands for {args.check_id}")
    resource: dict[str, Any] | None = None
    if args.resource:
        _, doc = _check_doc(_masked_run(_engagement(args)), args.check_id)
        resource = next(
            (r for r in doc.get("resources", [])
             if args.resource in (r.get("resource_name"), r.get("resource_id"))),
            None,
        )  # fmt: skip
        if resource is None:
            raise AgentCliError(f"{args.resource} is not a resource of {args.check_id}")
    region = args.region or (resource or {}).get("region")
    for command in commands:
        print(fill(command, resource, region if region and region != "global" else None))
    return 0


def cmd_validate_work(args: argparse.Namespace) -> int:
    from awsccr.agents.validate import validate_work

    problems = validate_work(_engagement(args))
    for problem in problems:
        print(f"problem: {problem}")
    print("validation passed" if not problems else f"{len(problems)} problem(s): fix and re-run")
    return 0 if not problems else 1


def cmd_render_report(args: argparse.Namespace) -> int:
    from awsccr.agents.report import render_report

    path = render_report(_engagement(args))
    print(f"rendered: {path.relative_to(_engagement(args).root)}")
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    from awsccr.agents.render import render

    eng = _engagement(args)
    written = render(eng)
    print(f"agent team rendered into {eng.root} ({len(written)} files)")
    print(f"start it with:  cd {eng.root} && claude")
    return 0


# --------------------------------------------------------------------- wiring


def register(sub: Any) -> None:
    agent = sub.add_parser("agent", help="commands for AI agents (masked data only); see `ccr`")
    agent.add_argument("--engagement", help="engagement folder (default: current folder)")
    asub = agent.add_subparsers(dest="agent_command", required=True)

    p = asub.add_parser("init", help="render the agent team (Claude Code) into the engagement")
    p.set_defaults(func=_wrap(cmd_init))
    p = asub.add_parser("status", help="status counts and per-service table")
    p.set_defaults(func=_wrap(cmd_status))
    p = asub.add_parser("checks", help="list checks, optionally filtered")
    p.add_argument("--status")
    p.add_argument("--service")
    p.set_defaults(func=_wrap(cmd_checks))
    p = asub.add_parser("show", help="one check: masked resources, ratings, evidence (JSON)")
    p.add_argument("check_id")
    p.add_argument("--all", action="store_true", help="include compliant resources")
    p.set_defaults(func=_wrap(cmd_show))
    p = asub.add_parser("repro", help="read-only AWS CLI commands to reproduce a finding")
    p.add_argument("check_id")
    p.add_argument("--resource", help="masked resource name or ID to fill in")
    p.add_argument("--region")
    p.set_defaults(func=_wrap(cmd_repro))
    p = asub.add_parser("validate-work", help="check agent outputs in work/ and report/")
    p.set_defaults(func=_wrap(cmd_validate_work))
    p = asub.add_parser("render-report", help="write report/findings.md in the report format")
    p.set_defaults(func=_wrap(cmd_render_report))
    p = asub.add_parser("rerun", help="re-run checks with the confirmed scope")
    p.add_argument("--checks", required=True, help="comma-separated check IDs")
    p.set_defaults(func=_wrap(cmd_rerun))


def _wrap(func: Any) -> Any:
    def run(args: argparse.Namespace) -> int:
        from awsccr.core.aws_helpers import AwsCallError

        try:
            rc: int = func(args)
            return rc
        except (AgentCliError, eng_mod.EngagementError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        except AwsCallError as exc:
            # AWS messages can name accounts and ARNs: report only type and operation.
            print(f"error: AWS {exc.error_type} on {exc.operation}; tell the user", file=sys.stderr)
            return 2

    return run
