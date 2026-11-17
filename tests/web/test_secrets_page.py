"""Secrets sweep page, its quarantine in the web UI and bundles, and the CLI (D-105)."""

from __future__ import annotations

import io
import time
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient

from awsccr import cli, secrets_sweep
from awsccr.core.config import Target
from awsccr.core.session import AccountSession
from awsccr.web.state import Access, Job
from tests.test_secrets_sweep import LAMBDA_SECRET, make_function
from tests.web.test_app import new_engagement, post
from tests.web.test_bundle import with_run
from tests.web.test_features import client, eng_of

__all__ = ["client"]  # pytest fixture re-export
REGION = "us-east-1"


def confirm(client: TestClient, slug: str, session: AccountSession, **kw: Any) -> Any:
    state = client.app.state.ccr  # type: ignore[attr-defined]
    state.access[slug] = Access(Target(name="test"), session, {"Account": "123456789012"}, True,
                                **kw)  # fmt: skip
    return state


def wait(job: Job) -> None:
    for _ in range(400):
        if job.status != "running":
            return
        time.sleep(0.05)


def test_sweep_from_the_page(client: TestClient, tmp_path: Path, session: AccountSession) -> None:
    make_function("with-env", {"DB_PASSWORD": LAMBDA_SECRET})
    slug = new_engagement(client)
    page = client.get(f"/e/{slug}/secrets").text
    assert "Connect and confirm an account" in page and "Run secrets sweep" not in page
    assert post(client, f"/e/{slug}/secrets/run").headers["location"] == f"/e/{slug}/access"
    assert client.post(f"/e/{slug}/secrets/run", data={"sources": "lambda_env"}).status_code == 403

    state = confirm(client, slug, session)
    page = client.get(f"/e/{slug}/secrets").text
    assert "Run secrets sweep" in page and "Lambda environment variables" in page
    assert "No sweeps yet" in page

    r = post(client, f"/e/{slug}/secrets/run", regions=REGION)
    assert "Choose at least one source" in unquote(r.headers["location"])
    r = post(client, f"/e/{slug}/secrets/run", sources=["lambda_env", "cfn_template"],
             regions=REGION)  # fmt: skip
    assert r.headers["location"] == f"/e/{slug}/secrets#job"
    job = state.sweep_jobs[slug]
    wait(job)
    assert job.status == "done", job.events
    assert all(LAMBDA_SECRET not in line for line in job.events)

    page = client.get(f"/e/{slug}/secrets").text
    [sweep] = secrets_sweep.list_sweeps(eng_of(tmp_path, slug))
    assert sweep["name"] in page and sweep["total_values"] == 1
    assert LAMBDA_SECRET not in page  # the UI shows counts, never values

    # Nothing under secrets/ can be downloaded.
    for path in (
        f"secrets/{sweep['name']}/extract.tsv",
        f"secrets/{sweep['name']}/manifest.json",
        f"runs/../secrets/{sweep['name']}/extract.tsv",
    ):
        assert client.get(f"/e/{slug}/file", params={"path": path}).status_code == 404


def test_sweep_and_scan_never_overlap(client: TestClient, session: AccountSession) -> None:
    slug = new_engagement(client)
    state = confirm(client, slug, session)
    state.jobs[slug] = Job()  # a scan is running
    r = post(client, f"/e/{slug}/secrets/run", sources="lambda_env", regions=REGION)
    assert "Wait for the scan" in unquote(r.headers["location"])
    state.jobs.pop(slug)
    state.sweep_jobs[slug] = Job()  # a sweep is running
    r = post(client, f"/e/{slug}/run", services="iam", regions=REGION)
    assert "Wait for the secrets sweep" in unquote(r.headers["location"])


def test_organization_access_is_refused(client: TestClient, session: AccountSession) -> None:
    from awsccr.core.org import OrgListing

    slug = new_engagement(client)
    confirm(client, slug, session, org=OrgListing.__new__(OrgListing))
    assert "connect with the member account" in client.get(f"/e/{slug}/secrets").text
    r = post(client, f"/e/{slug}/secrets/run", sources="lambda_env", regions=REGION)
    assert "runs on one account" in r.headers["location"].replace("%20", " ")


def test_results_pages_link_to_the_sweep(client: TestClient) -> None:
    slug = new_engagement(client)
    assert f'href="/e/{slug}/secrets"' in client.get(f"/e/{slug}/results").text


def test_bundle_never_contains_the_sweep(
    client: TestClient, tmp_path: Path, session: AccountSession
) -> None:
    slug, _run = with_run(client, tmp_path, session)
    make_function("with-env", {"DB_PASSWORD": LAMBDA_SECRET})
    secrets_sweep.run_sweep(eng_of(tmp_path, slug), session, [REGION])
    r = post(client, f"/e/{slug}/bundle")
    data = client.get(r.headers["location"]).content
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        assert not [n for n in zf.namelist() if "/secrets/" in n or "extract." in n]
        assert all(LAMBDA_SECRET.encode() not in zf.read(n) for n in zf.namelist())


def test_cli_sweep(
    tmp_path: Path,
    session: AccountSession,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from awsccr import engagement

    eng = engagement.create(tmp_path / "acme", "Acme Corp")
    make_function("with-env", {"DB_PASSWORD": LAMBDA_SECRET})
    monkeypatch.setattr(cli, "open_session", lambda *_a, **_k: session)
    base = ["secrets-sweep", "--engagement", str(eng.root), "--profile", "p"]

    assert cli.main([*base, "--regions", REGION, "--sources", "nope"]) != 0
    assert cli.main(base) != 0  # --regions is required
    assert cli.main([*base, "--regions", REGION, "--account-id", "1" * 12]) != 0
    assert not (eng.root / "secrets").exists()

    rc = cli.main([*base, "--regions", REGION, "--sources", "lambda_env"])
    out = capsys.readouterr().out
    assert rc == 0 and "secrets sweep OK: 1 value(s)" in out and LAMBDA_SECRET not in out
    [sweep] = secrets_sweep.list_sweeps(eng)
    assert sweep["sources"] == ["lambda_env"]
