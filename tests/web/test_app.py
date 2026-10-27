"""Local web UI end to end on moto (D-056)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import boto3
import pytest
from fastapi.testclient import TestClient

from awsccr import engagement
from awsccr.web.app import create_app

SECRET = "wJalrXUtnFEMI-ui-test-not-real"  # pragma: allowlist secret


@pytest.fixture
def client(aws: None, tmp_path: Path) -> TestClient:
    return TestClient(create_app(tmp_path / "engagements"), follow_redirects=False)


def csrf(client: TestClient) -> str:
    token: str = client.app.state.ccr.csrf_token  # type: ignore[attr-defined]
    return token


def post(tc: TestClient, url: str, **data: Any) -> Any:
    return tc.post(url, data={"csrf": csrf(tc), **data})


def new_engagement(client: TestClient) -> str:
    r = post(client, "/engagements", client="Acme Corp", folder="acme")
    assert r.status_code == 303 and r.headers["location"] == "/e/acme/access"
    return "acme"


def connect(client: TestClient, slug: str, **form: str) -> Any:
    return post(client, f"/e/{slug}/access", **({"method": "profile"} | form))


def test_full_flow(client: TestClient, tmp_path: Path) -> None:
    boto3.client("iam", region_name="us-east-1").create_group(GroupName="empty-group")
    slug = new_engagement(client)
    assert "Acme Corp" in client.get("/").text
    assert connect(client, slug).status_code == 303
    page = client.get(f"/e/{slug}/access").text
    assert "123456789012" in page and "Yes, this is the right account" in page
    assert client.get(f"/e/{slug}/scope").status_code == 303  # not confirmed yet
    post(client, f"/e/{slug}/access/confirm")
    assert "Start scan" in client.get(f"/e/{slug}/scope").text

    r = post(client, f"/e/{slug}/run", services="iam", regions="us-east-1")
    assert r.status_code == 303
    job = client.app.state.ccr.jobs[slug]  # type: ignore[attr-defined]
    for _ in range(200):
        if job.status != "running":
            break
        time.sleep(0.05)
    assert job.status == "done", job.events
    assert job.mask_problems == []
    events = client.get(f"/e/{slug}/run/events").text
    assert "event: progress" in events and '"status": "done"' in events

    results = client.get(f"/e/{slug}/results").text
    assert "IAM-14" in results and "Vulnerable" in results
    detail = client.get(f"/e/{slug}/check/IAM-14").text
    assert "empty-group" in detail
    assert client.get(f"/e/{slug}/results?status=VULNERABLE").status_code == 200
    assert "masked" in client.get(f"/e/{slug}/ai").text

    assert post(client, f"/e/{slug}/excel").status_code == 303
    assert post(client, f"/e/{slug}/export").status_code == 303
    downloads = client.get(f"/e/{slug}/downloads").text
    assert ".xlsx" in downloads and ".zip" in downloads

    eng = engagement.load(tmp_path / "engagements" / slug)
    assert eng.runs()  # the folder is kept for future reference: no delete route
    assert post(client, f"/e/{slug}/close", confirm_name="Acme Corp").status_code == 404
    assert eng.runs() and any(eng.path("exports").iterdir())


def test_dashboard_and_service_filter(client: TestClient) -> None:
    boto3.client("iam", region_name="us-east-1").create_group(GroupName="empty-group")
    slug = new_engagement(client)
    connect(client, slug)
    post(client, f"/e/{slug}/access/confirm")
    post(client, f"/e/{slug}/run", services=["iam", "s3"], regions="us-east-1")
    job = client.app.state.ccr.jobs[slug]  # type: ignore[attr-defined]
    for _ in range(300):
        if job.status != "running":
            break
        time.sleep(0.05)
    assert job.status == "done", job.events
    page = client.get(f"/e/{slug}/results").text
    assert 'class="donut"' in page and "By service" in page
    assert "banditAyush" in page
    iam_only = client.get(f"/e/{slug}/results", params={"service": "IAM"}).text
    assert "IAM-14" in iam_only and "S3-01" not in iam_only
    vulnerable = client.get(f"/e/{slug}/results", params={"status": "VULNERABLE"}).text
    assert "IAM-14" in vulnerable


def test_pasted_keys_never_echoed_or_stored(client: TestClient, tmp_path: Path) -> None:
    slug = new_engagement(client)
    r = connect(
        client, slug, method="keys", access_key_id="AKIDEXAMPLE", secret_access_key=SECRET,
        session_token="token-ui",
    )  # fmt: skip
    assert r.status_code == 303
    assert SECRET not in client.get(f"/e/{slug}/access").text
    stored = "".join(
        p.read_text(errors="ignore") for p in (tmp_path / "engagements").rglob("*") if p.is_file()
    )
    assert SECRET not in stored and "token-ui" not in stored


def test_csrf_and_host_checks(client: TestClient) -> None:
    assert client.post("/engagements", data={"client": "X"}).status_code == 403
    assert client.get("/", headers={"host": "evil.example"}).status_code == 403


def test_download_is_confined_to_the_engagement(client: TestClient) -> None:
    slug = new_engagement(client)
    assert client.get(f"/e/{slug}/file", params={"path": "../../etc/passwd"}).status_code == 404
    assert client.get(f"/e/{slug}/file", params={"path": "vault/token_map.json"}).status_code == 404
    assert client.get(f"/e/{slug}/file", params={"path": "engagement.yaml"}).status_code == 404


def test_bad_engagement_names(client: TestClient) -> None:
    assert client.get("/e/..%2F..%2Fetc/access").status_code == 404
    assert post(client, "/engagements", client="X", folder="bad/name").status_code == 400
    new_engagement(client)
    assert post(client, "/engagements", client="Acme Corp", folder="acme").status_code == 400


def test_results_for_runs_without_provenance(client: TestClient, tmp_path: Path) -> None:
    """Runs written before provenance existed must still render (regression)."""
    slug = new_engagement(client)
    run = tmp_path / "engagements" / slug / "runs" / "Acme" / "20260101T000000Z"
    run.mkdir(parents=True)
    check = {"check_id": "EC2-01", "check_title": "t", "service": "EC2", "status": "VULNERABLE",
             "severity": "High", "report": "true", "resources_vulnerable": 1,
             "resources_evaluated": 2, "errors": 0, "output_path": "ec2/x"}  # fmt: skip
    (run / "summary.json").write_text(json.dumps({"run": {"client": "Acme"}, "checks": [check]}))
    page = client.get(f"/e/{slug}/results")
    assert page.status_code == 200 and "EC2-01" in page.text
