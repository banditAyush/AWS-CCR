"""Local web UI for an engagement (D-056).

Single user, bound to localhost. Every page works on one engagement folder; credentials
stay in server memory. Requests whose Host header is not localhost are refused (DNS
rebinding), and every form POST carries a per-process CSRF token.
"""

from __future__ import annotations

import asyncio
import json
import math
import re
import secrets
import zipfile
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any

import boto3
import yaml
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from awsccr import engagement as eng_mod
from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.catalog import default_catalog
from awsccr.core.config import StaticCredentials, Target
from awsccr.core.session import open_session
from awsccr.web.state import Access, AppState, start_scan

HERE = Path(__file__).parent
SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
ALLOWED_HOSTS = {"localhost", "127.0.0.1", "[::1]", "testserver"}
DOWNLOAD_DIRS = ("runs", "masked", "report", "exports", "work")
STATUSES = ["VULNERABLE", "ERROR", "MANUAL_REVIEW", "NOT_VULNERABLE", "NOT_APPLICABLE"]
DONUT_RADIUS = 70
DONUT_GAP = 2.0  # px of surface between segments


def donut(counts: Counter[str]) -> list[dict[str, Any]]:
    """SVG stroke segments (status, count, share, dash, offset) for the status donut."""
    total = sum(counts.values())
    circumference = 2 * math.pi * DONUT_RADIUS
    segments: list[dict[str, Any]] = []
    start = 0.0
    shown = [s for s in STATUSES if counts.get(s)]
    for status in shown:
        length = circumference * counts[status] / total if total else 0.0
        gap = DONUT_GAP if len(shown) > 1 else 0.0
        segments.append(
            {
                "status": status,
                "count": counts[status],
                "share": round(100 * counts[status] / total) if total else 0,
                "dash": f"{max(length - gap, 0.5):.2f} {circumference:.2f}",
                "offset": f"{-start:.2f}",
            }
        )
        start += length
    return segments


def by_service(checks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per service: check counts by status, vulnerable resources; worst first."""
    rows: dict[str, dict[str, Any]] = {}
    for c in checks:
        row = rows.setdefault(
            c["service"], {"service": c["service"], "counts": Counter(), "total": 0, "resources": 0}
        )
        row["counts"][c["status"]] += 1
        row["total"] += 1
        row["resources"] += int(c.get("resources_vulnerable") or 0)
    return sorted(
        rows.values(),
        key=lambda r: (-r["counts"]["VULNERABLE"], -r["counts"]["ERROR"], r["service"].lower()),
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

    app = FastAPI(
        title="aws-ccr",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        dependencies=[Depends(verify_csrf)],
    )
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.globals["csrf"] = state.csrf_token
    templates.env.globals["statuses"] = STATUSES
    app.state.ccr = state

    @app.middleware("http")
    async def local_only(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        host = (request.headers.get("host") or "").rsplit(":", 1)[0].lower()
        if host not in ALLOWED_HOSTS:
            return Response("aws-ccr only answers on localhost", status_code=403)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    # ------------------------------------------------------------- helpers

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
        step = {"check.html": "results"}.get(name, name.removesuffix(".html"))
        return templates.TemplateResponse(request, name, {"slug": slug, "step": step, **ctx})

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
    ) -> Response:
        load(slug)
        creds = None
        if method == "keys":
            if not access_key_id or not secret_access_key:
                return page(
                    request,
                    "access.html",
                    slug,
                    error="Access key and secret are required.",
                    profiles=sorted(boto3.Session().available_profiles),
                )
            creds = StaticCredentials(
                access_key_id.strip(), secret_access_key.strip(), session_token.strip() or None
            )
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
    def confirm(slug: str) -> Response:
        load(slug)
        if slug not in state.access:
            return go(f"/e/{slug}/access")
        state.access[slug].confirmed = True
        return go(f"/e/{slug}/scope")

    @app.post("/e/{slug}/access/reset")
    def reset(slug: str) -> Response:
        state.access.pop(slug, None)
        return go(f"/e/{slug}/access")

    # ------------------------------------------------------------- scope and run

    @app.get("/e/{slug}/scope")
    def scope_page(request: Request, slug: str) -> Response:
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
        return page(
            request, "scope.html", slug,
            regions=regions, region_error=region_error,
            services=sorted(services.items(), key=lambda kv: kv[1]["name"].lower()),
            checks_yaml=eng.checks_path.read_text(encoding="utf-8"),
        )  # fmt: skip

    @app.post("/e/{slug}/checks-config")
    def save_checks(request: Request, slug: str, content: str = Form(...)) -> Response:
        eng = load(slug)
        try:
            data = yaml.safe_load(content)
            if not isinstance(data, dict):
                raise ValueError("the file must be a YAML mapping")
        except (yaml.YAMLError, ValueError) as exc:
            return go(f"/e/{slug}/scope?config_error={str(exc)[:200]}")
        eng.checks_path.write_text(content, encoding="utf-8")
        return go(f"/e/{slug}/scope?saved=1")

    @app.post("/e/{slug}/run")
    async def run(request: Request, slug: str) -> Response:
        eng = load(slug)
        access = state.access.get(slug)
        if not access or not access.confirmed:
            return go(f"/e/{slug}/access")
        job = state.jobs.get(slug)
        if job and job.status == "running":
            return go(f"/e/{slug}/run")
        form = await request.form()
        services = [str(s) for s in form.getlist("services")]
        regions: list[str] | str = (
            "all" if form.get("all_regions") else [str(r) for r in form.getlist("regions")]
        )
        if not regions:
            regions = [access.session.home_region]
        start_scan(state, slug, eng, services, regions)
        return go(f"/e/{slug}/run")

    @app.get("/e/{slug}/run")
    def run_page(request: Request, slug: str) -> Response:
        return page(request, "run.html", slug)

    @app.get("/e/{slug}/run/events")
    async def run_events(slug: str) -> StreamingResponse:
        load(slug)

        async def stream() -> AsyncIterator[str]:
            sent = 0
            while True:
                job = state.jobs.get(slug)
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

    # ------------------------------------------------------------- results

    @app.get("/e/{slug}/results")
    def results(
        request: Request, slug: str, run: str | None = None, status: str = "", service: str = ""
    ) -> Response:
        eng = load(slug)
        rdir = run_dir(eng, run)
        if rdir is None:
            return page(request, "results.html", slug, run=None)
        data = summary(rdir)
        checks = data.get("checks", [])
        counts = Counter(c["status"] for c in checks)
        services = sorted({c["service"] for c in checks})
        shown = [
            c for c in checks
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
        )  # fmt: skip

    @app.get("/e/{slug}/check/{check_id}")
    def check_detail(
        request: Request, slug: str, check_id: str, run: str | None = None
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
        return page(
            request,
            "check.html",
            slug,
            run=rdir.name,
            row=row,
            doc=doc,
            resources=resources,
            pretty=lambda v: json.dumps(v, indent=2, default=str),
        )

    # ------------------------------------------------------------- AI review

    @app.get("/e/{slug}/ai")
    def ai_page(request: Request, slug: str) -> Response:
        eng = load(slug)
        files = sorted(
            str(p.relative_to(eng.root))
            for folder in ("work", "report")
            for p in eng.path(folder).rglob("*") if p.is_file()
        )  # fmt: skip
        masked = sorted(p.name for p in eng.path("masked").iterdir() if p.is_dir())
        return page(request, "ai.html", slug, files=files, masked=masked)

    # ------------------------------------------------------------- downloads

    @app.get("/e/{slug}/downloads")
    def downloads(request: Request, slug: str) -> Response:
        eng = load(slug)
        exports = sorted(p.name for p in eng.path("exports").iterdir() if p.is_file())
        latest = eng.latest_run()
        excel = sorted(latest.glob("*.xlsx")) if latest else []
        return page(
            request,
            "downloads.html",
            slug,
            exports=exports,
            latest=latest,
            excel=[str(p.relative_to(eng.root)) for p in excel],
        )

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
        target = eng.path("exports") / f"{eng.root.name}_{latest.name}.zip"
        with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zf:
            for p in sorted(latest.rglob("*")):
                if p.is_file():
                    zf.write(p, Path("scan") / p.relative_to(latest))
            for p in sorted(eng.path("report").rglob("*")):
                if p.is_file():
                    zf.write(p, Path("report-masked") / p.relative_to(eng.path("report")))
        return go(f"/e/{slug}/downloads")

    @app.get("/e/{slug}/file")
    def download(slug: str, path: str) -> FileResponse:
        eng = load(slug)
        target = (eng.root / path).resolve()
        allowed = [eng.path(d).resolve() for d in DOWNLOAD_DIRS]
        if not any(target.is_relative_to(a) for a in allowed) or not target.is_file():
            raise HTTPException(404, "not available")
        return FileResponse(target, filename=target.name)

    return app
