"""Command line interface: ``awsccr run | list | validate | whoami | report-excel | gen-policy``."""

from __future__ import annotations

import argparse
import logging
import os
import sys
import time
from collections.abc import Sequence
from pathlib import Path

from awsccr import agentcli, aicli, diffcli, engagement, reportcli
from awsccr.core import auditlog
from awsccr.core.catalog import Catalog, default_catalog
from awsccr.core.config import ChecksConfig, Settings, Target, load_checks_config, load_settings
from awsccr.core.coverage import coverage, load_deferred
from awsccr.core.models import CheckResult, Scope
from awsccr.core.mutelist import MutelistError, load_mutelist
from awsccr.core.postprocess import PostOptions
from awsccr.core.registry import RegisteredCheck, RegistryError, discover
from awsccr.core.runner import AccountTarget, Task, execute
from awsccr.core.session import open_session
from awsccr.core.status import aggregate
from awsccr.core.targets import apply_expansion, expand_targets
from awsccr.rating.context import ContextError, load_context
from awsccr.reporting.files import write_atomic

log = logging.getLogger("awsccr")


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
    eng = engagement.load(Path(args.engagement)) if args.engagement else None
    checks_path = Path(args.checks_config) if args.checks_config else None
    if eng and not checks_path:
        checks_path = eng.checks_path
    checks_config: ChecksConfig = load_checks_config(checks_path)
    post = eng.post_options() if eng else PostOptions()
    if args.context:
        post.context_path = Path(args.context)
    if args.mutelist:
        post.mutelist_path = Path(args.mutelist)
    if post.context_path is not None:
        load_context(post.context_path)  # validate before any AWS call (D-076)
    catalog = default_catalog()
    selected = select_checks(catalog, discover(catalog), _split(args.service), _split(args.check))
    region_request = resolve_region_request(selected, args.regions, settings)
    if post.mutelist_path is not None:
        load_mutelist(post.mutelist_path, catalog)  # fail before any AWS call (D-077)
    expanded = expand_targets(
        build_targets(args, settings),
        home_region=settings.global_home_region,
        region_request=region_request,
        max_attempts=settings.max_attempts,
        opener=open_session,
    )
    for note in expanded.notes:
        print(note, file=sys.stderr)
    targets: list[AccountTarget] = expanded.account_targets
    if not targets:
        detail = "; ".join(f"{f.name}: {f.message}" for f in expanded.failures)
        raise UsageError("no accounts could be opened" + (f" ({detail})" if detail else ""))
    client = args.client or (eng.client if eng else None) or settings.client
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
        post=post,
    )
    if expanded.organizations or expanded.failures or expanded.skipped:
        apply_expansion(result, expanded)
    output_dir = Path(args.output_dir) if args.output_dir else settings.output_dir
    if eng and not args.output_dir:
        output_dir = eng.path("runs")
    run_dir = write_run(result, output_dir)
    for o in result.outcomes:
        print(
            f"{o.entry.check_id:<14} {o.status.value:<15} {o.rating.severity:<14} {o.entry.title}"
        )
    print(f"output: {run_dir}")
    if expanded.failures:
        print(
            f"error: {len(expanded.failures)} account(s) could not be scanned; "
            "see accounts_status in summary.json",
            file=sys.stderr,
        )
        return 1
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
        # For an organization target this is the org-reader identity.
        session = open_session(target.reader_target(), home_region=settings.global_home_region)
        ident = session.caller_identity()
        print(f"target:  {target.name}")
        print(f"account: {ident.get('Account')}")
        print(f"arn:     {ident.get('Arn')}")
        print(f"user_id: {ident.get('UserId')}")
    return 0


def cmd_report_excel(args: argparse.Namespace) -> int:
    from awsccr.reporting.excel_tracker import write_report

    result = write_report(
        Path(args.run),
        default_catalog(),
        out=Path(args.out) if args.out else None,
        force=args.force,
    )
    print(f"controls written: {len(result.written)}")
    for warning in result.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    if result.dropped_parts:
        print(
            "note: workbook parts not carried over by openpyxl (non-visual, D-037): "
            + ", ".join(result.dropped_parts),
            file=sys.stderr,
        )
    print(f"report: {result.path}")
    return 0


def cmd_gen_policy(args: argparse.Namespace) -> int:
    from awsccr.policy.generator import POLICY_PATH, generate, render

    build = generate([Path(r) for r in _split(args.run)])
    for key in build.excluded:
        print(f"excluded (see action_overrides.yaml): {key}")
    for where in build.unresolved:
        print(f"unmapped: operation at {where} could not be determined statically")
    for warning in build.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    if build.violations:
        print(f"error: non read-only actions: {', '.join(build.violations)}", file=sys.stderr)
        return 1
    out = Path(args.out) if args.out else POLICY_PATH
    text = render(build)
    if args.check:
        current = out.read_text(encoding="utf-8") if out.is_file() else ""
        if current != text:
            print(f"{out} is out of date; run awsccr gen-policy", file=sys.stderr)
            return 1
        print(f"{out} is up to date ({len(build.actions)} actions)")
        return 0
    write_atomic(out, text)
    print(f"actions: {len(build.actions)}  size: {build.compact_size()} characters")
    print(f"policy: {out}")
    return 0


def cmd_engagement_new(args: argparse.Namespace) -> int:
    eng = engagement.create(Path(args.folder), args.client, notes=args.notes or "")
    print(f"engagement: {eng.root}")
    print(f"client: {eng.client}  tool: {eng.meta['tool_version']} ({eng.meta['git_commit']})")
    return 0


def cmd_engagement_show(args: argparse.Namespace) -> int:
    eng = engagement.load(Path(args.folder))
    print(f"engagement: {eng.root}")
    print(f"client: {eng.client}  created: {eng.meta.get('created_at')}")
    for run in eng.runs():
        print(f"  run: {run.relative_to(eng.root)}")
    return 0


def cmd_mask(args: argparse.Namespace) -> int:
    from awsccr.agents import workfiles
    from awsccr.privacy.mask import mask_run

    eng = engagement.load(Path(args.engagement))
    run = Path(args.run) if args.run else eng.latest_run()
    if run is None:
        raise UsageError("the engagement has no runs to mask")
    result = mask_run(run, eng.path("masked"), eng.path("vault") / "token_map.json")
    workfiles.sync_review(eng)
    print(f"masked {result.files} files ({result.tokens_added} new tokens): {result.masked_dir}")
    if result.problems:
        for problem in result.problems:
            print(f"error: {problem}", file=sys.stderr)
        print("masking verification FAILED: do not give this copy to AI agents", file=sys.stderr)
        return 1
    print("verification passed: no real identifiers in the masked copy")
    return 0


def cmd_unmask(args: argparse.Namespace) -> int:
    from awsccr.privacy.mask import unmask_tree
    from awsccr.privacy.tokens import TokenMap

    eng = engagement.load(Path(args.engagement))
    tokens = TokenMap.load(eng.path("vault") / "token_map.json")
    out = Path(args.out) if args.out else eng.path("exports") / Path(args.src).name
    count = unmask_tree(Path(args.src), out, tokens)
    print(f"re-identified {count} file(s): {out}")
    return 0


def cmd_evidence(args: argparse.Namespace) -> int:
    """Capture PoC evidence for every finding step (read-only AWS CLI calls; D-065)."""
    from awsccr import evidence

    eng = engagement.load(Path(args.engagement))
    session = open_session(Target(name=args.profile, profile=args.profile),
                           home_region=args.home_region)  # fmt: skip
    if session.account_id != args.account_id:
        raise UsageError("the profile belongs to a different account than --account-id")
    creds = session.boto_session.get_credentials()
    if creds is None:
        raise UsageError(f"profile {args.profile} has no credentials")
    frozen = creds.get_frozen_credentials()
    env = evidence.cli_env(frozen.access_key, frozen.secret_key, frozen.token, args.home_region)

    def progress(item: evidence.StepEvidence, n: int, total: int) -> None:
        detail = f"exit {item.exit_code}" if item.exit_code is not None else item.note
        print(f"[{n}/{total}] {item.check_id} step {item.step}: {item.status} ({detail})")

    try:
        result = evidence.capture(eng, env, session.account_id, on_step=progress)
    except evidence.EvidenceError as exc:
        raise UsageError(str(exc)) from exc
    print(f"evidence: {result.counts()} -> {result.folder}")
    return 0


def cmd_secrets_sweep(args: argparse.Namespace) -> int:
    """Manual raw extract of likely secret locations into <engagement>/secrets/ (D-105)."""
    from awsccr import secrets_sweep

    eng = engagement.load(Path(args.engagement))
    try:
        sources = secrets_sweep.select_sources(_split(args.sources) or None)
    except secrets_sweep.SweepError as exc:
        raise UsageError(str(exc)) from exc
    if not args.regions:
        raise UsageError("pass --regions a,b or --regions all")
    regions: list[str] | str = "all" if args.regions.strip() == "all" else _split([args.regions])
    session = open_session(Target(name=args.profile, profile=args.profile),
                           home_region=args.home_region)  # fmt: skip
    if args.account_id and session.account_id != args.account_id:
        raise UsageError("the profile belongs to a different account than --account-id")

    def progress(res: secrets_sweep.SourceResult, n: int, total: int) -> None:
        print(f"[{n}/{total}] {res.source} {res.region}: {res.status}, "
              f"{res.values} value(s), {res.files} file(s)")  # fmt: skip

    try:
        result = secrets_sweep.run_sweep(
            eng, session, regions, [s.name for s in sources], on_progress=progress
        )
    except secrets_sweep.SweepError as exc:
        raise UsageError(str(exc)) from exc
    m = result.manifest
    for err in m["errors"]:
        where = f" {err['resource']}" if err.get("resource") else ""
        print(f"error: {err['source']} {err['region']}{where}: {err['error_type']} "
              f"{err['message']}", file=sys.stderr)  # fmt: skip
    print(f"secrets sweep {m['status']}: {m['total_values']} value(s), "
          f"{m['total_files']} file(s) -> {result.folder}")  # fmt: skip
    print("raw values: keep this folder local and delete it when the engagement closes")
    return 0 if m["status"] == "OK" else 2


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        import uvicorn

        from awsccr.web.app import create_app
    except ImportError as exc:
        raise UsageError('the web UI needs the web extra: pip install -e ".[web]"') from exc
    folder = Path(args.engagements).expanduser()
    if args.host not in ("127.0.0.1", "localhost", "::1") and not args.allow_remote:
        raise UsageError("refusing to listen beyond localhost (use --allow-remote in a container)")
    print(f"aws-ccr UI: http://127.0.0.1:{args.port}  (engagements in {folder})")
    uvicorn.run(create_app(folder), host=args.host, port=args.port, log_level="warning")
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
    run.add_argument(
        "--engagement",
        help="engagement folder: uses its client, checks.yaml and runs/ (see `engagement new`)",
    )
    run.add_argument(
        "--context", help="optional client context YAML (default: the engagement's context.yaml)"
    )
    run.add_argument(
        "--mutelist", help="optional accepted-risk YAML (default: the engagement's mutelist.yaml)"
    )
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

    rep = sub.add_parser("report-excel", help="fill a copy of the tracker from a run")
    rep.add_argument("--run", required=True, help="run directory (contains summary.json)")
    rep.add_argument("--out", help="report path (default: inside the run directory)")
    rep.add_argument("--force", action="store_true", help="overwrite an existing report")
    rep.set_defaults(func=cmd_report_excel)

    eng = sub.add_parser("engagement", help="create or inspect an engagement folder")
    eng_sub = eng.add_subparsers(dest="engagement_command", required=True)
    eng_new = eng_sub.add_parser("new", help="create a fresh engagement folder")
    eng_new.add_argument("folder")
    eng_new.add_argument("--client", required=True)
    eng_new.add_argument("--notes")
    eng_new.set_defaults(func=cmd_engagement_new)
    eng_show = eng_sub.add_parser("show", help="show an engagement and its runs")
    eng_show.add_argument("folder")
    eng_show.set_defaults(func=cmd_engagement_show)

    srv = sub.add_parser("serve", help="start the local web UI")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=8080)
    srv.add_argument(
        "--engagements",
        default=os.environ.get("AWSCCR_ENGAGEMENTS", "~/engagements"),
        help="folder holding engagement folders (default ~/engagements)",
    )
    srv.add_argument("--allow-remote", action="store_true", help=argparse.SUPPRESS)
    srv.set_defaults(func=cmd_serve)

    msk = sub.add_parser("mask", help="pseudonymise a run for AI agents, then verify it")
    msk.add_argument("--engagement", required=True)
    msk.add_argument("--run", help="run directory (default: the engagement's latest run)")
    msk.set_defaults(func=cmd_mask)
    unm = sub.add_parser("unmask", help="restore real identifiers in a file or folder (local)")
    unm.add_argument("--engagement", required=True)
    unm.add_argument("src", help="masked file or folder, e.g. <engagement>/report")
    unm.add_argument("--out", help="destination (default: <engagement>/exports/<name>)")
    unm.set_defaults(func=cmd_unmask)

    evd = sub.add_parser("evidence", help="run finding steps' read-only commands for PoC output")
    evd.add_argument("--engagement", required=True)
    evd.add_argument("--profile", required=True, help="AWS profile for the reviewed account")
    evd.add_argument("--account-id", required=True, help="expected account ID (safety check)")
    evd.add_argument("--home-region", default="us-east-1")
    evd.set_defaults(func=cmd_evidence)

    swp = sub.add_parser(
        "secrets-sweep",
        help="manual raw extract of likely secret locations for offline regex (D-105)",
    )
    swp.add_argument("--engagement", required=True)
    swp.add_argument("--profile", required=True, help="AWS profile for the reviewed account")
    swp.add_argument("--account-id", help="expected account ID (safety check)")
    swp.add_argument("--regions", help="comma-separated regions, or 'all'")
    swp.add_argument("--home-region", default="us-east-1")
    swp.add_argument(
        "--sources",
        action="append",
        help="comma-separated sources (default: all): lambda_env, cfn_stack_params, cfn_template",
    )
    swp.set_defaults(func=cmd_secrets_sweep)

    agentcli.register(sub)
    aicli.register(sub)
    diffcli.register(sub)
    reportcli.register(sub)

    pol = sub.add_parser("gen-policy", help="generate the read-only IAM audit policy")
    pol.add_argument(
        "--run", action="append", help="also include operations recorded by a run directory"
    )
    pol.add_argument("--out", help="policy path (default: iam-policy/readonly-audit-policy.json)")
    pol.add_argument("--check", action="store_true", help="fail if the policy file is stale")
    pol.set_defaults(func=cmd_gen_policy)

    return parser


def command_log_path(args: argparse.Namespace) -> Path:
    """The engagement's private ``runs/`` folder when the command names one, else ``output/``.

    ``runs/`` is owner-only and never readable by AI agents; the log holds raw
    paths and profile names (D-084).
    """
    folder = getattr(args, "engagement", None)
    if folder is None and getattr(args, "engagement_command", None):
        folder = getattr(args, "folder", None)
    if folder and (Path(folder) / "runs").is_dir():
        return Path(folder) / "runs" / auditlog.LOG_NAME
    return auditlog.default_log_path()


def main(argv: Sequence[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parser.parse_args(raw)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s %(message)s",
        stream=sys.stderr,
    )
    logging.getLogger("botocore").setLevel(logging.WARNING)
    started = time.time()
    rc: int | None = None
    error = ""
    try:
        rc = run_command(args)
        return rc
    except BaseException as exc:
        error = f"{type(exc).__name__}: {exc}"
        raise
    finally:
        auditlog.record(
            command_log_path(args),
            source="cli",
            command=["awsccr", *raw],
            started=started,
            exit_code=rc,
            error=error,
        )


def run_command(args: argparse.Namespace) -> int:
    try:
        rc: int = args.func(args)
        return rc
    except (
        UsageError,
        MutelistError,
        RegistryError,
        FileExistsError,
        FileNotFoundError,
        engagement.EngagementError,
        ContextError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
