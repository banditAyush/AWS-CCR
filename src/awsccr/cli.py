"""Command line interface: ``awsccr run | list | validate | whoami``."""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from awsccr.core.catalog import Catalog, default_catalog
from awsccr.core.config import ChecksConfig, Settings, Target, load_checks_config, load_settings
from awsccr.core.coverage import coverage, load_deferred
from awsccr.core.models import CheckResult, Scope
from awsccr.core.registry import RegisteredCheck, RegistryError, discover
from awsccr.core.runner import AccountTarget, Task, execute
from awsccr.core.session import open_session
from awsccr.core.status import aggregate

log = logging.getLogger("awsccr")

# Extra subcommands (report-excel, gen-policy) register here.
Registrar = Callable[["argparse._SubParsersAction[argparse.ArgumentParser]"], None]
EXTRA_COMMANDS: list[Registrar] = []


class UsageError(Exception):
    pass


def _split(values: Sequence[str] | None) -> list[str]:
    out: list[str] = []
    for v in values or []:
        out.extend(x.strip() for x in v.split(",") if x.strip())
    return out


def _matches_service(reg: RegisteredCheck, wanted: list[str]) -> bool:
    names = {reg.entry.service.lower(), reg.entry.service_slug, reg.entry.service_prefix.lower()}
    return any(w.lower() in names for w in wanted)


def select_checks(
    catalog: Catalog, registered: list[RegisteredCheck], services: list[str], checks: list[str]
) -> list[RegisteredCheck]:
    selected = registered
    if services:
        selected = [r for r in selected if _matches_service(r, services)]
        known = {
            n
            for e in catalog.active()
            for n in (e.service.lower(), e.service_slug, e.service_prefix.lower())
        }
        unknown = [s for s in services if s.lower() not in known]
        if unknown:
            raise UsageError(f"unknown service(s): {', '.join(unknown)}")
    if checks:
        ids: set[str] = set()
        for ref in checks:
            entry = catalog.resolve(ref)
            if entry is None:
                raise UsageError(f"unknown check {ref!r} (use an ID like EC2-04 or a module name)")
            if not any(r.entry.check_id == entry.check_id for r in registered):
                raise UsageError(f"check {entry.check_id} is in the catalog but not implemented")
            ids.add(entry.check_id)
        selected = [r for r in selected if r.entry.check_id in ids]
    if not selected:
        raise UsageError("no implemented checks match the selection")
    return selected


def resolve_region_request(
    selected: list[RegisteredCheck], cli_regions: str | None, settings: Settings
) -> list[str] | str | None:
    """Apply the global/regional region rules. Returns the region request."""
    scopes = {r.check.effective_scope(r.entry) for r in selected}
    has_global_pass = any(r.check.global_pass for r in selected)
    if scopes == {Scope.GLOBAL}:
        if cli_regions:
            raise UsageError(
                "the selected checks are all global and take no region; remove --regions"
            )
        return None
    request: list[str] | str | None = settings.regions
    if cli_regions:
        request = "all" if cli_regions.strip() == "all" else _split([cli_regions])
    if not request:
        raise UsageError(
            "regional checks selected: pass --regions a,b|all or set regions in config"
        )
    if Scope.GLOBAL in scopes or has_global_pass:
        print(
            "note: regions apply only to regional checks; global checks run once per account "
            f"using global_home_region={settings.global_home_region}",
            file=sys.stderr,
        )
    return request


def build_targets(args: argparse.Namespace, settings: Settings) -> list[Target]:
    if args.profile:
        if settings.targets:
            print("note: --profile overrides the targets in the config file", file=sys.stderr)
        return [Target(name=args.profile, profile=args.profile)]
    if not settings.targets:
        raise UsageError("no targets: pass --profile or set targets in the config file")
    return settings.targets


def _progress(task: Task, result: CheckResult) -> None:
    where = task.region or "global"
    status = (result.status or aggregate([result], task.registered.entry.automation)[0]).value
    log.info(
        "%s %s %s: %s", task.registered.entry.check_id, task.target.session.name, where, status
    )


def cmd_run(args: argparse.Namespace) -> int:
    from awsccr.reporting.output import write_run

    settings = load_settings(Path(args.config) if args.config else None)
    checks_config: ChecksConfig = load_checks_config(
        Path(args.checks_config) if args.checks_config else None
    )
    catalog = default_catalog()
    selected = select_checks(catalog, discover(catalog), _split(args.service), _split(args.check))
    region_request = resolve_region_request(selected, args.regions, settings)
    targets: list[AccountTarget] = []
    for target in build_targets(args, settings):
        session = open_session(
            target, home_region=settings.global_home_region, max_attempts=settings.max_attempts
        )
        regions, skipped = session.resolve_regions(region_request)
        if skipped:
            print(
                f"note: {target.name}: regions not enabled, skipped: {', '.join(skipped)}",
                file=sys.stderr,
            )
        targets.append(AccountTarget(session=session, regions=regions, skipped_regions=skipped))
    client = args.client or settings.client
    if not client:
        raise UsageError("--client is required")
    result = execute(
        selected,
        targets,
        client=client,
        config=checks_config,
        concurrency=settings.concurrency,
        global_home_region=settings.global_home_region,
        progress=_progress,
    )
    output_dir = Path(args.output_dir) if args.output_dir else settings.output_dir
    run_dir = write_run(result, output_dir)
    for o in result.outcomes:
        print(
            f"{o.entry.check_id:<14} {o.status.value:<15} {o.rating.severity:<14} {o.entry.title}"
        )
    print(f"output: {run_dir}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    catalog = default_catalog()
    registered = {r.entry.check_id for r in discover(catalog)}
    services = [s.lower() for s in _split(args.service)]
    deferred = load_deferred()
    for e in catalog.active():
        if services and not (
            {e.service.lower(), e.service_slug, e.service_prefix.lower()} & set(services)
        ):
            continue
        state = (
            "implemented"
            if e.check_id in registered
            else ("deferred" if e.check_id in deferred else "todo")
        )
        flags = []
        if not e.report:
            flags.append("report=false")
        if e.automation != "automated":
            flags.append(e.automation)
        print(
            f"{e.check_id:<14} {e.scope.value:<8} {state:<11} {e.severity:<13} {e.title}"
            + (f"  [{', '.join(flags)}]" if flags else "")
        )
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    catalog = default_catalog()
    try:
        checks = discover(catalog)
    except RegistryError as exc:
        print(f"registry errors: {exc}")
        return 1
    cov = coverage(catalog, checks, load_deferred())
    print(
        f"catalog active: {len(catalog.active())}  registered: {len(cov.registered)}  "
        f"deferred: {len(cov.deferred)}  missing: {len(cov.missing)}"
    )
    inconsistent = False
    for label, items in (
        ("deferred but also registered", cov.deferred_and_registered),
        ("deferred IDs not in catalog", cov.deferred_unknown),
        ("deferred without a reason", cov.deferred_without_reason),
    ):
        if items:
            inconsistent = True
            print(f"{label}: {', '.join(items)}")
    if cov.missing and args.strict:
        print(f"missing: {', '.join(cov.missing)}")
    failed = inconsistent or (args.strict and bool(cov.missing))
    return 1 if failed else 0


def cmd_whoami(args: argparse.Namespace) -> int:
    """Show the caller identity for a profile (read-only ``sts:GetCallerIdentity``)."""
    settings = load_settings(Path(args.config) if args.config else None)
    for target in build_targets(args, settings):
        session = open_session(target, home_region=settings.global_home_region)
        ident = session.caller_identity()
        print(f"target:  {target.name}")
        print(f"account: {ident.get('Account')}")
        print(f"arn:     {ident.get('Arn')}")
        print(f"user_id: {ident.get('UserId')}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="awsccr", description="Read-only AWS configuration review"
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run checks and write output")
    run.add_argument("--client", help="client name (output folder)")
    run.add_argument("--config", help="settings YAML (default: none)")
    run.add_argument("--checks-config", help="checks YAML (default: config/checks.yaml)")
    run.add_argument("--service", action="append", help="service name, prefix or slug; repeatable")
    run.add_argument("--check", action="append", help="check ID or module name; repeatable")
    run.add_argument("--profile", help="named AWS profile (overrides config targets)")
    run.add_argument("--regions", help="comma-separated regions, or 'all' (regional checks only)")
    run.add_argument("--output-dir", help="output root (default from config, else ./output)")
    run.set_defaults(func=cmd_run)

    lst = sub.add_parser("list", help="list catalog checks and implementation state")
    lst.add_argument("--service", action="append")
    lst.set_defaults(func=cmd_list)

    val = sub.add_parser("validate", help="check catalog vs registry consistency")
    val.add_argument("--strict", action="store_true", help="fail if any ID is unimplemented")
    val.set_defaults(func=cmd_validate)

    who = sub.add_parser("whoami", help="show the AWS identity a profile resolves to")
    who.add_argument("--profile", help="named AWS profile (overrides config targets)")
    who.add_argument("--config", help="settings YAML (default: none)")
    who.set_defaults(func=cmd_whoami)

    for register in EXTRA_COMMANDS:
        register(sub)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s %(message)s",
        stream=sys.stderr,
    )
    logging.getLogger("botocore").setLevel(logging.WARNING)
    try:
        rc: int = args.func(args)
        return rc
    except (UsageError, RegistryError, FileExistsError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
