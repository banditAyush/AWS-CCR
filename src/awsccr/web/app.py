"""Local web UI for an engagement (D-056).

Single user, bound to localhost. Every page works on one engagement folder; credentials
stay in server memory. Requests whose Host header is not localhost are refused (DNS
rebinding), and every form POST carries a per-process CSRF token.
"""

from __future__ import annotations

import asyncio
import json
import re
import secrets
import time
import zipfile
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import quote, urlencode

import boto3
import yaml
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError

from awsccr import engagement as eng_mod
from awsccr.agents import claude_session, workfiles
from awsccr.agents.backends import BackendError, load_backends
from awsccr.agents.runner import RunnerError, backends_path, check_policy
from awsccr.agents.schemas import IMPACT_ORDER
from awsccr.core import auditlog
from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.catalog import default_catalog
from awsccr.core.config import ACCOUNT_ID_RE, OrganizationSource, StaticCredentials, Target
from awsccr.core.org import OrganizationError, enumerate_organization
from awsccr.core.session import open_session
from awsccr.reportcli import export_name
from awsccr.reporting import runlabel
from awsccr.reporting.summary import DONUT_RADIUS, STATUSES, by_service, donut
from awsccr.web import ai, views
from awsccr.web.state import (
    Access,
    AppState,
    Job,
    start_agent_job,
    start_ai_job,
    start_evidence_job,
    start_rerun_job,
    start_scan,
    start_sweep_job,
)

HERE = Path(__file__).parent
SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
ALLOWED_HOSTS = {"localhost", "127.0.0.1", "[::1]", "testserver"}
INVENTORY_ROWS = 2000  # rows rendered on the Inventory tab; the CSV has all
DOWNLOAD_DIRS = ("runs", "masked", "report", "exports", "work")
BUNDLE_SUFFIX = "_deliverables.zip"
INLINE_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox"


def _ids(text: str, label: str) -> tuple[str, ...]:
    ids = tuple(dict.fromkeys(x for x in re.split(r"[\s,]+", text.strip()) if x))
    bad = [x for x in ids if not ACCOUNT_ID_RE.match(x)]
    if bad:
        raise ValueError(f"{label}: not 12-digit account IDs: {', '.join(bad)}")
    return ids


def organization_source(
    *,
    member_role_name: str,
    profile: str,
    role_arn: str,
    reader_external_id: str,
    mfa_serial: str,
    member_external_id: str,
    include: str,
    exclude: str,
    include_management: bool,
    pasted_keys: bool,
) -> OrganizationSource:
    """The organization source from the Access form (same rules as settings files, D-078)."""
    role_name = member_role_name.strip()
    if not role_name or "/" in role_name or ":" in role_name:
        raise ValueError("Member role name is required and must be a role name, not an ARN.")
    role = role_arn.strip() or None
    prof = None if pasted_keys else (profile.strip() or None)
    return OrganizationSource(
        member_role_name=role_name,
        profile=None if role else prof,
        source_profile=prof if role else None,
        role_arn=role,
        reader_external_id=reader_external_id.strip() or None,
        mfa_serial=(mfa_serial.strip() or None) if role else None,
        external_id=member_external_id.strip() or None,
        include_accounts=_ids(include, "Include accounts"),
        exclude_accounts=_ids(exclude, "Exclude accounts"),
        include_management=include_management,
    )


def create_app(engagements_dir: Path) -> FastAPI:
    engagements_dir = engagements_dir.expanduser().resolve()
    engagements_dir.mkdir(parents=True, exist_ok=True)
    state = AppState(engagements_dir=engagements_dir, csrf_token=secrets.token_urlsafe(32))

    async def verify_csrf(request: Request) -> None:
        """Every form POST must carry this process's token (form parsing is cached)."""
        if request.method == "POST":
            form = await request.form()
            if not secrets.compare_digest(str(form.get("csrf", "")), state.csrf_token):
                raise HTTPException(403, "invalid form token; reload the page")

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield
        state.stop_jobs()  # no agent outlives the server

    app = FastAPI(
        title="aws-ccr",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        dependencies=[Depends(verify_csrf)],
    )
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.globals["csrf"] = state.csrf_token
    templates.env.globals["statuses"] = STATUSES
    templates.env.filters["run_label"] = runlabel.run_label
    templates.env.filters["run_when"] = runlabel.when
    templates.env.filters["clock"] = lambda t: time.strftime("%H:%M %Z", time.localtime(t))
    app.state.ccr = state

    @app.middleware("http")
    async def local_only(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        host = (request.headers.get("host") or "").rsplit(":", 1)[0].lower()
        if host not in ALLOWED_HOSTS:
            return Response("aws-ccr only answers on localhost", status_code=403)
        started = time.time()
        response = await call_next(request)
        if request.method == "POST":
            # Command log (D-084): the action and its HTTP status only, never form
            # values (the Access form carries credentials).
            auditlog.record(
                action_log_path(request.url.path),
                source="web",
                command=["web", "POST", request.url.path],
                started=started,
                exit_code=response.status_code,
            )
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    # ------------------------------------------------------------- helpers

    def action_log_path(url_path: str) -> Path:
        match = re.match(r"^/e/([^/]+)/", url_path)
        if match and SLUG_RE.match(match.group(1)):
            runs = engagements_dir / match.group(1) / "runs"
            if runs.is_dir():
                return runs / auditlog.LOG_NAME
        return engagements_dir / auditlog.LOG_NAME

    def load(slug: str) -> eng_mod.Engagement:
        if not SLUG_RE.match(slug):
            raise HTTPException(404, "unknown engagement")
        try:
            return eng_mod.load(engagements_dir / slug)
        except eng_mod.EngagementError as exc:
            raise HTTPException(404, str(exc)) from exc

    def page(request: Request, name: str, slug: str | None = None, **ctx: Any) -> Response:
        if slug:
            ctx.setdefault("eng", load(slug))
            ctx.setdefault("access", state.access.get(slug))
            ctx.setdefault("job", state.jobs.get(slug))
            ctx.setdefault("progress", progress(ctx["eng"], ctx["access"]))
        step = {
            "check.html": "results",
            "exposure.html": "results",
            "attack_paths.html": "results",
            "attack_signals.html": "results",
            "api_calls.html": "results",
            "inventory.html": "results",
            "secrets_sweep.html": "results",
            "finding_edit.html": "ai",
        }.get(name, name.removesuffix(".html"))
        return templates.TemplateResponse(request, name, {"slug": slug, "step": step, **ctx})

    def progress(eng: eng_mod.Engagement, access: Access | None) -> dict[str, bool]:
        """Which engagement steps are finished, from what is on disk (for the step rail)."""
        scanned = bool(eng.runs())
        reviewed = any((eng.path("work") / "triage").glob("*.json"))
        exported = any(eng.path("exports").glob("findings_*"))
        return {
            "access": scanned or bool(access and access.confirmed),
            "scope": scanned,
            "run": scanned,
            "results": scanned,
            "ai": exported or (reviewed and any((eng.path("report") / "findings").glob("*.json"))),
            "downloads": exported,
        }

    def go(url: str) -> RedirectResponse:
        return RedirectResponse(url, status_code=303)

    def run_dir(eng: eng_mod.Engagement, run: str | None) -> Path | None:
        runs = eng.runs()
        if run:
            match = [r for r in runs if r.name == run]
            if not match:
                raise HTTPException(404, "unknown run")
            return match[0]
        return runs[-1] if runs else None

    def summary(run: Path) -> dict[str, Any]:
        data: dict[str, Any] = json.loads((run / "summary.json").read_text(encoding="utf-8"))
        return data

    # ------------------------------------------------------------- engagements

    @app.get("/")
    def home(request: Request) -> Response:
        items = []
        for folder in sorted(engagements_dir.iterdir()):
            if (folder / eng_mod.META_FILE).is_file():
                try:
                    eng = eng_mod.load(folder)
                except eng_mod.EngagementError:
                    continue
                items.append({"slug": folder.name, "eng": eng, "runs": len(eng.runs())})
        return page(request, "home.html", engagements=items, folder=engagements_dir)

    @app.post("/engagements")
    def create(client: str = Form(...), folder: str = Form(""), notes: str = Form("")) -> Response:
        slug = folder.strip() or re.sub(r"[^A-Za-z0-9._-]+", "-", client.strip()).strip("-")
        if not SLUG_RE.match(slug):
            raise HTTPException(400, "folder name may use letters, digits, '.', '_' and '-'")
        try:
            eng_mod.create(engagements_dir / slug, client, notes=notes)
        except eng_mod.EngagementError as exc:
            raise HTTPException(400, str(exc)) from exc
        return go(f"/e/{slug}/access")

    @app.get("/e/{slug}")
    def open_engagement(slug: str) -> Response:
        load(slug)
        return go(f"/e/{slug}/access")

    # ------------------------------------------------------------- access

    @app.get("/e/{slug}/access")
    def access_page(request: Request, slug: str) -> Response:
        profiles = sorted(boto3.Session().available_profiles)
        return page(request, "access.html", slug, profiles=profiles)

    @app.post("/e/{slug}/access")
    def connect(
        request: Request,
        slug: str,
        method: str = Form(...),
        profile: str = Form(""),
        role_arn: str = Form(""),
        external_id: str = Form(""),
        mfa_serial: str = Form(""),
        mfa_code: str = Form(""),
        access_key_id: str = Form(""),
        secret_access_key: str = Form(""),
        session_token: str = Form(""),
        home_region: str = Form("us-east-1"),
        reader_external_id: str = Form(""),
        member_role_name: str = Form(""),
        member_external_id: str = Form(""),
        include_accounts: str = Form(""),
        exclude_accounts: str = Form(""),
        include_management: str = Form(""),
    ) -> Response:
        load(slug)

        def failed(error: str) -> Response:
            return page(
                request,
                "access.html",
                slug,
                error=error,
                profiles=sorted(boto3.Session().available_profiles),
            )

        creds = None
        if method == "keys" or (method == "org" and access_key_id.strip()):
            if not access_key_id or not secret_access_key:
                return failed("Access key and secret are required.")
            creds = StaticCredentials(
                access_key_id.strip(), secret_access_key.strip(), session_token.strip() or None
            )
        if method == "org":
            try:
                org = organization_source(
                    member_role_name=member_role_name,
                    profile=profile,
                    role_arn=role_arn,
                    reader_external_id=reader_external_id,
                    mfa_serial=mfa_serial,
                    member_external_id=member_external_id,
                    include=include_accounts,
                    exclude=exclude_accounts,
                    include_management=bool(include_management),
                    pasted_keys=creds is not None,
                )
            except ValueError as exc:
                return failed(str(exc))
            target = Target(name="organization", organization=org, credentials=creds)
            try:
                reader = open_session(
                    target.reader_target(),
                    home_region=home_region or "us-east-1",
                    token_prompt=lambda _serial: mfa_code.strip(),
                )
                identity = reader.caller_identity()
                listing = enumerate_organization(reader, org)
            except OrganizationError as exc:
                state.access.pop(slug, None)
                return failed(f"Could not list the organization: {exc.message}")
            except (AwsCallError, Exception) as exc:  # show any connection problem to the user
                state.access.pop(slug, None)
                msg = str(exc)
                if secret_access_key:
                    msg = msg.replace(secret_access_key, "********")
                return failed(f"Could not connect: {msg}")
            state.access[slug] = Access(
                target=target,
                session=reader,
                identity=identity,
                org=listing,
                org_accounts=[a.id for a in listing.selected],
            )
            return go(f"/e/{slug}/access")
        target = Target(
            name=profile or role_arn or "pasted credentials",
            profile=(profile or None) if method in ("profile", "role") else None,
            role_arn=(role_arn.strip() or None) if method == "role" else None,
            external_id=(external_id.strip() or None) if method == "role" else None,
            mfa_serial=(mfa_serial.strip() or None) if method == "role" else None,
            credentials=creds,
        )
        try:
            session = open_session(
                target,
                home_region=home_region or "us-east-1",
                token_prompt=lambda _serial: mfa_code.strip(),
            )
            identity = session.caller_identity()
        except (AwsCallError, Exception) as exc:  # show any connection problem to the user
            state.access.pop(slug, None)
            msg = str(exc).replace(secret_access_key, "********") if secret_access_key else str(exc)
            return page(
                request,
                "access.html",
                slug,
                error=f"Could not connect: {msg}",
                profiles=sorted(boto3.Session().available_profiles),
            )
        state.access[slug] = Access(target=target, session=session, identity=identity)
        return go(f"/e/{slug}/access")

    @app.post("/e/{slug}/access/confirm")
    async def confirm(request: Request, slug: str) -> Response:
        load(slug)
        access = state.access.get(slug)
        if access is None:
            return go(f"/e/{slug}/access")
        if access.org is not None:
            form = await request.form()
            listed = [a.id for a in access.org.selected]
            chosen = {str(a) for a in form.getlist("accounts")}
            picked = [a for a in listed if a in chosen]
            if not picked:
                return page(
                    request,
                    "access.html",
                    slug,
                    error="Tick at least one account to scan.",
                    profiles=sorted(boto3.Session().available_profiles),
                )
            access.org_accounts = picked
        access.confirmed = True
        return go(f"/e/{slug}/scope")

    @app.post("/e/{slug}/access/reset")
    def reset(slug: str) -> Response:
        state.access.pop(slug, None)
        return go(f"/e/{slug}/access")

    # ------------------------------------------------------------- scope and run

    def scope_view(request: Request, slug: str, **extra: Any) -> Response:
        eng = load(slug)
        access = state.access.get(slug)
        if not access or not access.confirmed:
            return go(f"/e/{slug}/access")
        try:
            regions = access.session.enabled_regions()
            region_error = None
        except AwsCallError as exc:
            regions, region_error = [], str(exc)
        services: dict[str, dict[str, Any]] = {}
        for reg in state.registered():
            e = reg.entry
            svc = services.setdefault(e.service_slug, {"name": e.service, "count": 0})
            svc["count"] += 1
        configs = {
            name: extra.pop(f"{name}_file", None) or views.config_file(eng, name)
            for name in ("context", "mutelist")
        }
        return page(
            request, "scope.html", slug,
            regions=regions, region_error=region_error,
            services=sorted(services.items(), key=lambda kv: kv[1]["name"].lower()),
            checks_yaml=eng.checks_path.read_text(encoding="utf-8"),
            configs=configs, **extra,
        )  # fmt: skip

    @app.get("/e/{slug}/scope")
    def scope_page(request: Request, slug: str, msg: str = "") -> Response:
        return scope_view(request, slug, msg=msg)

    @app.post("/e/{slug}/checks-config")
    def save_checks(request: Request, slug: str, content: str = Form(...)) -> Response:
        eng = load(slug)
        try:
            data = yaml.safe_load(content)
            if not isinstance(data, dict):
                raise ValueError("the file must be a YAML mapping")
        except (yaml.YAMLError, ValueError) as exc:
            return go(f"/e/{slug}/scope?config_error={quote(str(exc)[:200])}")
        eng.checks_path.write_text(content, encoding="utf-8")
        return go(f"/e/{slug}/scope?saved=1")

    @app.post("/e/{slug}/optional-config/{name}")
    def save_optional(request: Request, slug: str, name: str, content: str = Form("")) -> Response:
        """Save context.yaml or mutelist.yaml (validated; empty = off, never deleted)."""
        eng = load(slug)
        if name not in views.EXAMPLES:
            raise HTTPException(404, "unknown configuration file")
        try:
            msg = views.save_config(eng, name, content)
        except ValueError as exc:
            current = views.config_file(eng, name, content=content)
            current.error = str(exc)
            return scope_view(request, slug, **{f"{name}_file": current})
        return go(f"/e/{slug}/scope?msg={quote(msg)}#{name}")

    @app.post("/e/{slug}/run")
    async def run(request: Request, slug: str) -> Response:
        eng = load(slug)
        access = state.access.get(slug)
        if not access or not access.confirmed:
            return go(f"/e/{slug}/access")
        job = state.jobs.get(slug)
        if job and job.status == "running":
            return go(f"/e/{slug}/run")
        ai_job = state.ai_jobs.get(slug)
        if ai_job and ai_job.status == "running":
            msg = quote("Wait for the AI job to finish or stop it: a new scan starts a new review")
            return go(f"/e/{slug}/ai?err={msg}#job")
        if sweep_running(slug):
            # Both drain the shared API call log; running them together would mix entries.
            return go(f"/e/{slug}/secrets?err={quote('Wait for the secrets sweep to finish')}")
        form = await request.form()
        services = [str(s) for s in form.getlist("services")]
        regions: list[str] | str = (
            "all" if form.get("all_regions") else [str(r) for r in form.getlist("regions")]
        )
        if not regions:
            regions = [access.session.home_region]
        start_scan(state, slug, eng, services, regions)
        eng.save_meta(scope=views.scope_meta(access, regions, services))
        return go(f"/e/{slug}/run")

    @app.get("/e/{slug}/run")
    def run_page(request: Request, slug: str) -> Response:
        return page(request, "run.html", slug)

    def job_stream(jobs: dict[str, Job], slug: str) -> StreamingResponse:
        async def stream() -> AsyncIterator[str]:
            sent = 0
            while True:
                job = jobs.get(slug)
                if job is None:
                    yield "event: idle\ndata: {}\n\n"
                    return
                with job.lock:
                    new = job.events[sent:]
                    sent += len(new)
                for line in new:
                    yield f"data: {json.dumps({'line': line})}\n\n"
                info = {"done": job.done, "total": job.total, "status": job.status}
                yield f"event: progress\ndata: {json.dumps(info)}\n\n"
                if job.status != "running":
                    return
                await asyncio.sleep(0.5)

        return StreamingResponse(stream(), media_type="text/event-stream")

    @app.get("/e/{slug}/run/events")
    async def run_events(slug: str) -> StreamingResponse:
        load(slug)
        return job_stream(state.jobs, slug)

    # ------------------------------------------------------------- results

    @app.get("/e/{slug}/results")
    def results(
        request: Request,
        slug: str,
        run: str | None = None,
        status: str = "",
        service: str = "",
        account: str = "",
    ) -> Response:
        eng = load(slug)
        rdir = run_dir(eng, run)
        if rdir is None:
            return page(request, "results.html", slug, run=None)
        data = summary(rdir)
        checks = data.get("checks", [])
        counts = Counter(c["status"] for c in checks)
        services = sorted({c["service"] for c in checks})
        accounts = views.accounts(data)
        scanned = [a for a in accounts if a.get("status") == "SCANNED" and a.get("account_id")]
        if account and account not in {str(a["account_id"]) for a in scanned}:
            account = ""
        rows = views.account_rows(rdir, checks, account) if account else checks
        shown = [
            c for c in rows
            if (not status or c["status"] == status) and (not service or c["service"] == service)
        ]  # fmt: skip
        order = {s: i for i, s in enumerate(STATUSES)}
        shown.sort(key=lambda c: (order.get(c["status"], 9), c["check_id"]))
        return page(
            request, "results.html", slug,
            run=rdir.name, runs=[r.name for r in eng.runs()], data=data, checks=shown,
            counts=counts, services=services, status=status, service=service,
            donut=donut(counts), donut_r=DONUT_RADIUS, service_rows=by_service(checks),
            vulnerable_resources=sum(int(c.get("resources_vulnerable") or 0) for c in checks),
            accounts=accounts, scanned_accounts=scanned, account=account,
            failed_accounts=[a for a in accounts if a.get("status") == "ERROR"],
            muted_resources=sum(int(c.get("resources_muted") or 0) for c in checks),
            fully_muted=sum(1 for c in checks if c.get("fully_muted")),
            exposure=data.get("exposure"), attack=data.get("attack_paths"),
            context=data.get("context"),
            mutelist=data.get("mutelist"), can_compare=len(eng.runs()) >= 2,
        )  # fmt: skip

    @app.get("/e/{slug}/exposure")
    def exposure_page(request: Request, slug: str, run: str | None = None) -> Response:
        eng = load(slug)
        rdir = run_dir(eng, run)
        if rdir is None:
            return page(request, "exposure.html", slug, run=None)
        return page(
            request, "exposure.html", slug,
            run=rdir.name, runs=[r.name for r in eng.runs()],
            doc=views.exposure(rdir), data=summary(rdir),
        )  # fmt: skip

    def inventory_rows(
        rdir: Path, service: str, account: str, q: str, vulnerable: str
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        from awsccr.reporting.inventory import build_inventory
        from awsccr.reporting.runio import load_run

        inv = build_inventory(load_run(rdir))
        needle = q.strip().lower()
        rows = [
            r for r in inv["resources"]
            if (not service or r["service"] == service)
            and (not account or r["account_id"] == account)
            and (not vulnerable or r["vulnerable_checks"])
            and (not needle or any(needle in str(r[k]).lower() for k in (
                "resource_name", "resource_id", "resource_arn", "resource_type")))
        ]  # fmt: skip
        return inv, rows

    @app.get("/e/{slug}/inventory")
    def inventory_page(
        request: Request, slug: str, run: str | None = None, service: str = "",
        account: str = "", q: str = "", vulnerable: str = "",
    ) -> Response:  # fmt: skip
        eng = load(slug)
        rdir = run_dir(eng, run)
        if rdir is None:
            return page(request, "inventory.html", slug, run=None)
        inv, rows = inventory_rows(rdir, service, account, q, vulnerable)
        return page(
            request, "inventory.html", slug,
            run=rdir.name, runs=[r.name for r in eng.runs()], inv=inv,
            rows=rows[:INVENTORY_ROWS], shown_cap=INVENTORY_ROWS, matched=len(rows),
            service=service, account=account, q=q, vulnerable=vulnerable,
            accounts=sorted({r["account_id"] for r in inv["resources"]}),
            query=urlencode({k: v for k, v in {"run": rdir.name, "service": service,
                             "account": account, "q": q, "vulnerable": vulnerable}.items() if v}),
        )  # fmt: skip

    @app.get("/e/{slug}/inventory.csv")
    def inventory_csv(
        slug: str, run: str | None = None, service: str = "", account: str = "",
        q: str = "", vulnerable: str = "",
    ) -> Response:  # fmt: skip
        from awsccr.reporting.csv_writer import render
        from awsccr.reporting.inventory import CSV_COLUMNS, csv_rows

        eng = load(slug)
        rdir = run_dir(eng, run)
        if rdir is None:
            raise HTTPException(404, "no scans yet")
        _, rows = inventory_rows(rdir, service, account, q, vulnerable)
        name = f"inventory_{rdir.name}{'_' + service if service else ''}.csv"
        return Response(
            render(csv_rows(rows), CSV_COLUMNS),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{name}"'},
        )

    @app.get("/e/{slug}/api-calls")
    def api_calls_page(
        request: Request, slug: str, run: str | None = None, errors: str = "",
        q: str = "", service: str = "",
    ) -> Response:  # fmt: skip
        eng = load(slug)
        rdir = run_dir(eng, run)
        if rdir is None:
            return page(request, "api_calls.html", slug, run=None)
        doc = views.api_calls(rdir, errors_only=bool(errors), q=q, service=service)
        if doc is not None:
            # Totals come from the whole log even when the table is filtered.
            doc["stats"] = summary(rdir).get("api_calls") or doc["stats"]
        return page(
            request, "api_calls.html", slug,
            run=rdir.name, runs=[r.name for r in eng.runs()], doc=doc, errors_only=bool(errors),
            q=q, service=service,
            rel=rdir.relative_to(eng.root).as_posix(), has_scan_log=(rdir / "scan.log").is_file(),
        )  # fmt: skip

    @app.get("/e/{slug}/attack-paths")
    def attack_paths_page(request: Request, slug: str, run: str | None = None) -> Response:
        eng = load(slug)
        rdir = run_dir(eng, run)
        if rdir is None:
            return page(request, "attack_paths.html", slug, run=None)
        doc = views.attack_paths(rdir)
        data = summary(rdir)
        return page(
            request, "attack_paths.html", slug,
            run=rdir.name, runs=[r.name for r in eng.runs()], doc=doc, data=data,
            exposure=data.get("exposure"),
            counts=views.path_counts(doc) if doc else {},
            graphs=[views.path_graph(p) for p in doc.get("resources") or []] if doc else [],
            chains=views.role_chains(rdir), chains_shown=views.ROLE_CHAINS_SHOWN,
            accepted=sum(1 for p in (doc or {}).get("resources") or []
                         if p.get("includes_accepted_risk")),
            undetected=sum(1 for p in (doc or {}).get("resources") or [] if p.get("undetected")),
            detection_unknown=sum(1 for p in (doc or {}).get("resources") or []
                                  if p.get("detection_unknown")),
        )  # fmt: skip

    @app.get("/e/{slug}/attack-signals")
    def attack_signals_page(request: Request, slug: str, run: str | None = None) -> Response:
        eng = load(slug)
        rdir = run_dir(eng, run)
        if rdir is None:
            return page(request, "attack_signals.html", slug, run=None)
        return page(
            request, "attack_signals.html", slug,
            run=rdir.name, runs=[r.name for r in eng.runs()],
            doc=views.attack_signals(rdir), data=summary(rdir),
        )  # fmt: skip

    # ------------------------------------------------------------- secrets sweep (D-105)

    def sweep_running(slug: str) -> bool:
        job = state.sweep_jobs.get(slug)
        return bool(job and job.status == "running")

    @app.get("/e/{slug}/secrets")
    def secrets_page(request: Request, slug: str, err: str = "") -> Response:
        from awsccr import secrets_sweep

        eng = load(slug)
        access = state.access.get(slug)
        regions: list[str] = []
        region_error = None
        if access and access.confirmed and access.org is None:
            try:
                regions = access.session.enabled_regions()
            except AwsCallError as exc:
                region_error = str(exc)
        scoped = (eng.meta.get("scope") or {}).get("regions")
        default_regions = scoped if isinstance(scoped, list) else []
        latest = eng.latest_run()
        return page(
            request, "secrets_sweep.html", slug,
            sweep_job=state.sweep_jobs.get(slug), sweeps=secrets_sweep.list_sweeps(eng),
            sources=secrets_sweep.SOURCES, regions=regions, region_error=region_error,
            default_regions=default_regions, all_scoped=scoped == "all",
            run=latest.name if latest else None, err=err,
            sweep_root=eng.root / secrets_sweep.SWEEP_DIR,
        )  # fmt: skip

    @app.post("/e/{slug}/secrets/run")
    async def secrets_run(request: Request, slug: str) -> Response:
        eng = load(slug)
        access = state.access.get(slug)
        if not access or not access.confirmed:
            return go(f"/e/{slug}/access")
        if access.org is not None:
            msg = "The sweep runs on one account: connect with that account's profile or role"
            return go(f"/e/{slug}/secrets?err={quote(msg)}")
        if sweep_running(slug):
            return go(f"/e/{slug}/secrets")
        job = state.jobs.get(slug)
        if job and job.status == "running":
            return go(f"/e/{slug}/secrets?err={quote('Wait for the scan to finish')}")
        form = await request.form()
        sources = [str(s) for s in form.getlist("sources")]
        if not sources:
            return go(f"/e/{slug}/secrets?err={quote('Choose at least one source')}")
        regions: list[str] | str = (
            "all" if form.get("all_regions") else [str(r) for r in form.getlist("regions")]
        )
        if not regions:
            regions = [access.session.home_region]
        start_sweep_job(state, slug, eng, regions, sources)
        return go(f"/e/{slug}/secrets#job")

    @app.get("/e/{slug}/secrets/events")
    async def secrets_events(slug: str) -> StreamingResponse:
        load(slug)
        return job_stream(state.sweep_jobs, slug)

    @app.get("/e/{slug}/compare")
    def compare(request: Request, slug: str, base: str = "", head: str = "") -> Response:
        from awsccr.reporting.diff import CLASS_HELP, CLASSES, diff_runs, write_diff
        from awsccr.reporting.runio import load_run

        eng = load(slug)
        names = [r.name for r in eng.runs()]
        ctx: dict[str, Any] = {"runs": names, "base": base, "head": head}
        if len(names) < 2:
            return page(request, "compare.html", slug, **ctx)
        ctx["base"] = base = base or names[-2]
        ctx["head"] = head = head or names[-1]
        if base == head:
            return page(request, "compare.html", slug, error="Pick two different scans.", **ctx)
        base_dir, head_dir = run_dir(eng, base), run_dir(eng, head)
        assert base_dir is not None and head_dir is not None
        diff = diff_runs(load_run(base_dir), load_run(head_dir))
        out = views.diff_dir(eng, base, head)
        if not (out.is_dir() and any(out.iterdir())):  # reuse an existing diff, never overwrite
            write_diff(diff, out)
        return page(
            request, "compare.html", slug,
            diff=diff, classes=CLASSES, class_help=CLASS_HELP,
            checks=[c for c in diff.checks if any(c.counts.values())],
            files=[(n, f"{out.relative_to(eng.root).as_posix()}/{n}")
                   for n in ("retest.md", "diff.csv", "diff.json") if (out / n).is_file()],
            reversed_order=names.index(base) > names.index(head),
            **ctx,
        )  # fmt: skip

    @app.get("/e/{slug}/check/{check_id}")
    def check_detail(
        request: Request, slug: str, check_id: str, run: str | None = None, account: str = ""
    ) -> Response:
        eng = load(slug)
        rdir = run_dir(eng, run)
        if rdir is None:
            raise HTTPException(404, "no runs")
        row = next((c for c in summary(rdir)["checks"] if c["check_id"] == check_id), None)
        if row is None:
            raise HTTPException(404, "check not in this run")
        doc = json.loads((rdir / row["output_path"] / "all_resources.json").read_text())
        resources = sorted(
            doc.get("resources", []), key=lambda r: (r["compliant"], r["resource_name"])
        )
        if account:
            resources = [r for r in resources if str(r.get("account_id")) == account]
        return page(
            request,
            "check.html",
            slug,
            account=account,
            run=rdir.name,
            row=row,
            doc=doc,
            resources=resources,
            pretty=lambda v: json.dumps(v, indent=2, default=str),
        )

    # ------------------------------------------------------------- AI review

    @app.get("/e/{slug}/ai")
    def ai_page(
        request: Request,
        slug: str,
        real: int = 0,
        msg: str = "",
        err: str = "",
        xmsg: str = "",
        xerr: str = "",
        preview: str = "",
    ) -> Response:
        eng = load(slug)
        job = state.ai_jobs.get(slug)
        job_running = bool(job and job.status == "running")
        if not job_running:  # a job keeps the files it is working on until it ends
            workfiles.sync_review(eng)
        review = workfiles.load_review(eng)
        rows, defaults, config_error = ai.backends(eng)
        triage = ai.triage_rows(eng)
        findings = ai.finding_rows(eng, real=bool(real))
        final = ai.final_report(eng, findings)
        preview_text = None
        if preview and preview in ai.exports(eng) and preview.endswith(".md"):
            preview_text = (eng.path("exports") / preview).read_text(encoding="utf-8")
        access = state.access.get(slug)
        ready = ai.readiness(eng)
        scan_job = state.jobs.get(slug)
        latest = eng.latest_masked()
        return page(
            request, "ai.html", slug,
            ready=ready, backends=rows, defaults=defaults,
            config_error=config_error,
            # A finished job from an earlier scan says nothing about this one.
            ai_job=job if job and (job_running or job.scan in ("", review and review["scan"]))
            else None,
            scan_running=bool(scan_job and scan_job.status == "running"),
            newer_scan=bool(job_running and latest and review and review["scan"] != latest.name),
            review=ai.review_state(eng, triage, findings, final, ready),
            earlier_reviews=workfiles.earlier_reviews(eng),
            log_warnings=ai.log_warnings(eng, real=bool(real)),
            scans=[r.name for r in eng.runs()],
            triage=triage, impact_options=ai.impact_options, impacts=list(IMPACT_ORDER),
            pending=sum(r.state == "pending" for r in triage),
            findings=findings, real=bool(real), msg=msg, err=err, xmsg=xmsg, xerr=xerr,
            final=final,
            preview=preview, preview_text=preview_text,
            backends_yaml=ai.backends_text(eng), error_checks=ai.error_checks(eng),
            operator_notes=ai.operator_notes(eng), agent=ai.agent_card(eng),
            # Evidence commands run with one account's credentials: not for organizations.
            can_capture=bool(access and access.confirmed and access.org is None),
        )  # fmt: skip

    @app.post("/e/{slug}/ai/evidence")
    def ai_evidence(slug: str) -> Response:
        eng = load(slug)
        access = state.access.get(slug)
        if not access or not access.confirmed:
            return go(f"/e/{slug}/access")
        if access.org is not None:
            msg = quote("Evidence capture needs a single-account connection, not an organization")
            return go(f"/e/{slug}/ai?xerr={msg}#final")
        job = state.ai_jobs.get(slug)
        if job and job.status == "running":
            return go(f"/e/{slug}/ai?xerr=Another+job+is+already+running#final")
        start_evidence_job(state, slug, eng)
        return go(f"/e/{slug}/ai#job")

    @app.post("/e/{slug}/ai/init")
    def ai_init(slug: str) -> Response:
        from awsccr.agents.render import render

        render(load(slug))
        return go(f"/e/{slug}/ai?msg=Agent+team+rendered+into+the+engagement+folder")

    @app.post("/e/{slug}/ai/allow")
    def ai_allow(slug: str, name: str = Form(...), allow: str = Form("1")) -> Response:
        try:
            ai.set_allowed(load(slug), name, allow == "1")
        except BackendError as exc:
            return go(f"/e/{slug}/ai?err={quote(str(exc))}")
        return go(f"/e/{slug}/ai#models")

    @app.post("/e/{slug}/ai/backends")
    def ai_backends(slug: str, text: str = Form(...)) -> Response:
        try:
            ai.save_backends(load(slug), text)
        except BackendError as exc:
            return go(f"/e/{slug}/ai?err={quote('backends.yaml not saved: ' + str(exc))}#models")
        return go(f"/e/{slug}/ai?msg=backends.yaml+saved#models")

    def ai_busy(slug: str) -> str:
        """Why no AI job can start now; the working files must stay put while one runs."""
        job = state.ai_jobs.get(slug)
        if job and job.status == "running":
            return "Another job is already running"
        scan = state.jobs.get(slug)
        if scan and scan.status == "running":
            return "A scan is running: its results start a new review when it finishes"
        return ""

    @app.post("/e/{slug}/ai/step")
    def ai_step(
        slug: str, step: str = Form(...), backend: str = Form(...), include_muted: str = Form("")
    ) -> Response:
        """The Triage and Draft buttons: Claude Code or any model, chosen in the Run with list."""
        eng = load(slug)
        phase = {"triage": "analyse", "draft": "draft"}.get(step)
        if phase is None:
            raise HTTPException(400, "unknown step")
        back = "#step-triage" if step == "triage" else "#findings"
        busy = ai_busy(slug)
        if busy:
            return go(f"/e/{slug}/ai?err={quote(busy)}{back}")
        problem = claude_session.phase_problem(eng, phase)
        if problem:
            return go(f"/e/{slug}/ai?err={quote(problem)}{back}")
        stage = "triage" if step == "triage" else "write"
        try:
            cfg = load_backends(backends_path(eng)).get(backend, stage)
            check_policy(eng, cfg)
        except (RunnerError, BackendError) as exc:
            return go(f"/e/{slug}/ai?err={quote(str(exc))}{back}")
        if cfg.type == "claude_code":
            return start_agent(slug, eng, phase, claude_session.phase_prompt(phase))
        start_ai_job(
            state, slug, eng, stage, backend,
            include_muted=bool(include_muted), then_qa=step == "draft",
        )  # fmt: skip
        return go(f"/e/{slug}/ai#job")

    @app.post("/e/{slug}/ai/job/dismiss")
    def ai_job_dismiss(slug: str) -> Response:
        load(slug)
        job = state.ai_jobs.get(slug)
        if job and job.status != "running":
            del state.ai_jobs[slug]
        return go(f"/e/{slug}/ai")

    @app.post("/e/{slug}/ai/run")
    def ai_run(
        slug: str,
        stage: str = Form(...),
        backend: str = Form(...),
        check_id: str = Form(""),
        include_muted: str = Form(""),
    ) -> Response:
        eng = load(slug)
        back = (
            "#findings" if check_id and stage != "triage" else "#triage" if check_id else "#models"
        )
        busy = ai_busy(slug)
        if busy:
            return go(f"/e/{slug}/ai?err={quote(busy)}{back}")
        if stage not in ai.STAGE_ROLE:
            raise HTTPException(400, "unknown stage")
        if check_id and not ai.CHECK_ID_RE.match(check_id):
            raise HTTPException(400, "not a check ID")
        try:
            check_policy(eng, load_backends(backends_path(eng)).get(backend, stage))
        except (RunnerError, BackendError) as exc:
            return go(f"/e/{slug}/ai?err={quote(str(exc))}{back}")
        checks = [check_id] if check_id else None
        start_ai_job(state, slug, eng, stage, backend, checks, bool(include_muted))
        return go(f"/e/{slug}/ai#job")

    def start_agent(slug: str, eng: eng_mod.Engagement, phase: str, prompt: str) -> Response:
        busy = ai_busy(slug)
        if busy:
            return go(f"/e/{slug}/ai?err={quote(busy)}#agent")
        problems = claude_session.preflight(eng)
        if problems:
            return go(f"/e/{slug}/ai?err={quote('; '.join(problems))}#agent")
        start_agent_job(state, slug, eng, phase, prompt)
        return go(f"/e/{slug}/ai#job")

    @app.post("/e/{slug}/ai/agent/run")
    def ai_agent_run(slug: str, phase: str = Form(...)) -> Response:
        eng = load(slug)
        try:
            prompt = claude_session.phase_prompt(phase)
        except claude_session.SessionError as exc:
            raise HTTPException(400, str(exc)) from exc
        problem = claude_session.phase_problem(eng, phase)
        if problem:
            return go(f"/e/{slug}/ai?err={quote(problem)}#agent")
        return start_agent(slug, eng, phase, prompt)

    @app.post("/e/{slug}/ai/agent/message")
    def ai_agent_message(slug: str, message: str = Form("")) -> Response:
        eng = load(slug)
        try:
            prompt = claude_session.message_prompt(eng, message)
        except claude_session.SessionError as exc:
            return go(f"/e/{slug}/ai?err={quote(str(exc))}#agent")
        return start_agent(slug, eng, "message", prompt)

    @app.post("/e/{slug}/ai/agent/stop")
    def ai_agent_stop(slug: str) -> Response:
        load(slug)
        job = state.ai_jobs.get(slug)
        if job and job.cancel is not None:
            job.cancel()
        return go(f"/e/{slug}/ai#job")

    @app.post("/e/{slug}/ai/rerun")
    def ai_rerun(slug: str, checks: str = Form("")) -> Response:
        eng = load(slug)
        access = state.access.get(slug)
        if not access or not access.confirmed:
            return go(f"/e/{slug}/access")
        if access.org is not None:
            msg = quote("Re-runs need a single-account connection, not an organization")
            return go(f"/e/{slug}/ai?err={msg}#rerun")
        job = state.ai_jobs.get(slug)
        if job and job.status == "running":
            return go(f"/e/{slug}/ai?err=Another+job+is+already+running#rerun")
        wanted = sorted({c.strip().upper() for c in re.split(r"[,\s]+", checks) if c.strip()})
        if not wanted or not all(ai.CHECK_ID_RE.match(c) for c in wanted):
            return go(f"/e/{slug}/ai?err=Give+one+or+more+check+IDs,+such+as+IAM-04#rerun")
        start_rerun_job(state, slug, eng, wanted)
        return go(f"/e/{slug}/ai#job")

    def finding_form(
        request: Request,
        slug: str,
        check_id: str,
        values: dict[str, Any],
        problems: list[str] | None = None,
    ) -> Response:
        steps = list(values.get("steps_to_reproduce") or [])
        steps += [{"description": "", "command": ""}] * 3  # spare rows, blank ones are dropped
        return page(
            request, "finding_edit.html", slug,
            check_id=check_id, values=values, steps=steps, problems=problems or [],
            impacts=list(IMPACT_ORDER),
        )  # fmt: skip

    @app.get("/e/{slug}/ai/finding/{check_id}/edit")
    def ai_finding_edit(request: Request, slug: str, check_id: str) -> Response:
        try:
            values = ai.load_finding(load(slug), check_id)
        except ValueError as exc:
            raise HTTPException(404, str(exc)) from exc
        return finding_form(request, slug, check_id, values)

    @app.post("/e/{slug}/ai/finding/{check_id}/edit")
    def ai_finding_save(
        request: Request,
        slug: str,
        check_id: str,
        finding_title: str = Form(""),
        potential_impact: str = Form(""),
        description: str = Form(""),
        business_risk: str = Form(""),
        technical_risk: str = Form(""),
        remediation: str = Form(""),
        affected_parameters: str = Form(""),
        affected_resources: str = Form(""),
        step_description: Annotated[list[str] | None, Form()] = None,
        step_command: Annotated[list[str] | None, Form()] = None,
    ) -> Response:
        eng = load(slug)
        data = ai.build_finding(
            check_id,
            {
                "finding_title": finding_title,
                "potential_impact": potential_impact,
                "description": description,
                "business_risk": business_risk,
                "technical_risk": technical_risk,
                "remediation": remediation,
            },
            affected_parameters,
            affected_resources,
            step_description or [],
            step_command or [],
        )
        try:
            ai.save_finding(eng, check_id, data)
        except ai.FindingEditError as exc:
            return finding_form(request, slug, check_id, data, exc.problems)
        except ValueError as exc:
            raise HTTPException(404, str(exc)) from exc
        msg = quote(f"{check_id} saved. Its QA verdict was cleared: run QA again.")
        return go(f"/e/{slug}/ai?msg={msg}#f-{check_id}")

    @app.post("/e/{slug}/ai/finding/{check_id}/remove")
    def ai_finding_remove(slug: str, check_id: str) -> Response:
        try:
            ai.remove_finding(load(slug), check_id)
        except ValueError as exc:
            raise HTTPException(404, str(exc)) from exc
        msg = quote(f"{check_id} removed from the report (kept in work/history).")
        return go(f"/e/{slug}/ai?msg={msg}#findings")

    @app.get("/e/{slug}/ai/events")
    async def ai_events(slug: str) -> StreamingResponse:
        load(slug)
        return job_stream(state.ai_jobs, slug)

    @app.post("/e/{slug}/ai/approve")
    def ai_approve(
        slug: str,
        check_id: str = Form(...),
        status: str = Form(...),
        rating_condition: str = Form(""),
        potential_impact: str = Form(""),
        note: str = Form(""),
    ) -> Response:
        try:
            ai.save_approval(load(slug), check_id, status, rating_condition, potential_impact, note)
        except (ValueError, ValidationError) as exc:
            return go(f"/e/{slug}/ai?err={quote(str(exc)[:200])}#triage")
        return go(f"/e/{slug}/ai#triage")

    @app.post("/e/{slug}/ai/approve-all")
    def ai_approve_all(slug: str) -> Response:
        count = ai.approve_all_confirms(load(slug))
        return go(f"/e/{slug}/ai?msg=Approved+{count}+confirmed+decision(s)#triage")

    @app.post("/e/{slug}/ai/common-word")
    def ai_common_word(slug: str, token: str = Form(...), common: str = Form("1")) -> Response:
        """Mark or unmark a token's value as a common word; both are in the command log."""
        eng = load(slug)
        back = f"/e/{slug}/ai?real=1"
        busy = ai_busy(slug)
        if busy:
            return go(f"{back}&err={quote(busy)}#log-warnings")
        started = time.time()
        try:
            ai.set_common_word(eng, token, common == "1")
        except ValueError as exc:
            return go(f"{back}&err={quote(str(exc))}#log-warnings")
        action = "mark-common-word" if common == "1" else "unmark-common-word"
        auditlog.record(
            eng.path("runs") / auditlog.LOG_NAME,
            source="web", command=["web", "ai", action, token], started=started, exit_code=0,
        )  # fmt: skip
        return go(f"{back}&msg={quote(f'{token}: updated')}#log-warnings")

    @app.post("/e/{slug}/ai/export-anyway")
    def ai_export_anyway(slug: str, reason: str = Form("")) -> Response:
        """Export despite validation problems, with a reason kept in the command log."""
        eng = load(slug)
        if not reason.strip():
            return go(f"/e/{slug}/ai?xerr={quote('Give a reason to export anyway')}#final")
        started = time.time()
        problems = ai.validate_work(eng)
        try:
            path = ai.export_report(eng, override_reason=reason)
        except ai.ExportError as exc:
            return go(f"/e/{slug}/ai?xerr={quote(str(exc))}#final")
        auditlog.record(
            eng.path("runs") / auditlog.LOG_NAME,
            source="web", command=["web", "ai", "export-anyway"], started=started, exit_code=0,
            extra={"override_reason": reason.strip(), "export": path.name,
                   "problems_overridden": problems},
        )  # fmt: skip
        msg = quote(f"Exported {path.name} with {len(problems)} problem(s) overridden")
        return go(f"/e/{slug}/ai?xmsg={msg}&preview={path.name}#final")

    @app.post("/e/{slug}/ai/export")
    def ai_export(slug: str) -> Response:
        try:
            path = ai.export_report(load(slug))
        except ai.ExportError as exc:
            return go(f"/e/{slug}/ai?xerr={quote(str(exc))}#final")
        msg = quote(f"Exported {path.name} (also listed on Downloads)")
        return go(f"/e/{slug}/ai?xmsg={msg}&preview={path.name}#final")

    # ------------------------------------------------------------- downloads

    @app.get("/e/{slug}/downloads")
    def downloads(request: Request, slug: str) -> Response:
        eng = load(slug)
        exports = sorted(
            p.name
            for p in eng.path("exports").iterdir()
            if p.is_file() and not p.name.startswith(".")
        )
        reports = ai.exports(eng)
        html_reports = sorted(
            (e for e in exports if e.startswith("executive_report_") and e.endswith(".html")),
            reverse=True,
        )
        latest = eng.latest_run()
        excel = sorted(latest.glob("*.xlsx")) if latest else []
        return page(
            request,
            "downloads.html",
            slug,
            reports=reports,
            html_reports=html_reports,
            html_latest=export_name(latest) if latest else "",
            exports=[
                e
                for e in exports
                if e not in reports and e not in html_reports and not e.endswith(BUNDLE_SUFFIX)
            ],
            bundles=sorted(
                (e for e in exports if e.endswith(BUNDLE_SUFFIX)),
                key=lambda e: (eng.path("exports") / e).stat().st_mtime,
                reverse=True,
            ),
            latest=latest,
            runs=[r.name for r in eng.runs()],
            excel=[str(p.relative_to(eng.root)) for p in excel],
        )

    @app.post("/e/{slug}/report-html")
    def report_html(slug: str) -> Response:
        """Executive report from the latest RAW run (real identifiers) into exports/."""
        from awsccr.reporting.html_report import write_report_html
        from awsccr.reporting.runio import load_run

        eng = load(slug)
        latest = eng.latest_run()
        if latest is None:
            raise HTTPException(400, "run a scan first")
        write_report_html(load_run(latest), eng.path("exports") / export_name(latest), force=True)
        return go(f"/e/{slug}/downloads")

    @app.post("/e/{slug}/excel")
    def excel(slug: str) -> Response:
        from awsccr.reporting.excel_tracker import write_report

        eng = load(slug)
        latest = eng.latest_run()
        if latest is None:
            raise HTTPException(400, "run a scan first")
        write_report(latest, default_catalog(), force=True)
        return go(f"/e/{slug}/downloads")

    @app.post("/e/{slug}/export")
    def export(slug: str) -> Response:
        eng = load(slug)
        latest = eng.latest_run()
        if latest is None:
            raise HTTPException(400, "run a scan first")
        from awsccr.reporting.bundle import scan_entries

        target = eng.path("exports") / f"{eng.root.name}_{latest.name}.zip"
        with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zf:
            for p, arc in scan_entries(latest).items():
                zf.write(p, f"scan/{arc}")
            for p in sorted(eng.path("report").rglob("*")):
                if p.is_file():
                    zf.write(p, Path("report-masked") / p.relative_to(eng.path("report")))
        return go(f"/e/{slug}/downloads")

    @app.post("/e/{slug}/bundle")
    def bundle(slug: str, run: str = Form("")) -> Response:
        """One scan's deliverables in one zip (D-094), then download it.

        ``run`` picks a scan by folder name; empty means the latest.
        """
        from awsccr.reporting.bundle import write_bundle

        eng = load(slug)
        rdir = run_dir(eng, run or None)
        if rdir is None:
            raise HTTPException(400, "run a scan first")
        result = write_bundle(eng, rdir, default_catalog())
        return go(f"/e/{slug}/file?path=exports/{quote(result.path.name)}")

    @app.get("/e/{slug}/file")
    def download(slug: str, path: str, inline: str = "") -> FileResponse:
        eng = load(slug)
        target = (eng.root / path).resolve()
        allowed = [eng.path(d).resolve() for d in DOWNLOAD_DIRS]
        if not any(target.is_relative_to(a) for a in allowed) or not target.is_file():
            raise HTTPException(404, "not available")
        if inline and target.suffix.lower() == ".html":
            # View in a tab: no scripts, no network, sandboxed (the report needs none).
            return FileResponse(
                target,
                filename=target.name,
                media_type="text/html; charset=utf-8",
                content_disposition_type="inline",
                headers={"Content-Security-Policy": INLINE_CSP},
            )
        return FileResponse(target, filename=target.name)

    return app
