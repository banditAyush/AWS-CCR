"""Web UI: attack paths tab (D-082) with a synthetic run."""

from __future__ import annotations

import json
from pathlib import Path

import boto3
import pytest
from fastapi.testclient import TestClient

from awsccr import engagement
from awsccr.core.collector import CollectorCache
from awsccr.core.runner import CheckOutcome
from awsccr.core.session import AccountSession
from awsccr.reporting.output import write_run
from awsccr.shared import attack_paths as ap
from tests.shared.test_attack_paths import (
    ctx,
    exposure_row,
    make_run,
    outcome,
    res,
    with_exposure,
    with_iam,
)
from tests.shared.test_iam_analysis import user
from tests.shared.test_role_graph import ROOT, arn, assume_on, trust, trusted
from tests.web.test_app import new_engagement

ACCT = "123456789012"


@pytest.fixture
def client(aws: None, tmp_path: Path) -> TestClient:
    from awsccr.web.app import create_app

    return TestClient(create_app(tmp_path / "engagements"), follow_redirects=False)


def synthetic_run(runs: Path, *extra: CheckOutcome) -> Path:
    arn = "arn:aws:s3:::acme-logs"
    run = make_run(
        *extra,
        outcome(
            "S3-04",
            res(
                "s3-bucket",
                "acme-logs",
                arn=arn,
                reason="Versioning is disabled.",
                mute={"entry": 1, "expires": "2099-01-01"},
            ),
        ),
        outcome(
            "CT-09",
            res(
                "cloudtrail-trail",
                "trail-arn",
                name="main-trail",
                arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/main-trail",
                s3_bucket="acme-logs",
            ),
        ),
    )
    with_exposure(run, exposure_row("s3-bucket", "acme-logs", "public_bucket", arn=arn))
    run.summary_extras["exposure"] = {"total": 1, "not_collected": 0, "errors": 0}
    ap.attack_paths(run, ctx(CollectorCache()))
    return write_run(run, runs, timestamp="20261101T000000Z")


def test_attack_paths_page(client: TestClient, tmp_path: Path) -> None:
    slug = new_engagement(client)
    eng = engagement.load(tmp_path / "engagements" / slug)
    synthetic_run(eng.path("runs"))

    results = client.get(f"/e/{slug}/results").text
    assert f"/e/{slug}/attack-paths?run=" in results  # the tab
    assert "2 path(s)" in results and "1 High" in results and "1 Medium" in results
    assert "rule(s) not fully evaluated" in results

    page = client.get(f"/e/{slug}/attack-paths")
    assert page.status_code == 200
    text = page.text
    assert "Public S3 bucket holding CloudTrail logs" in text
    assert "stores the CloudTrail logs of trail main-trail" in text  # narrative
    assert text.index("holding CloudTrail logs") < text.index("weak data protection")  # High first
    assert "includes accepted risk" in text  # S3-04 resource is muted
    assert '<svg class="ap-graph"' in text and "marker-end" in text
    assert "ENTRY" in text and "TARGET" in text
    assert f"/e/{slug}/check/S3-04?run=20261101T000000Z" in text
    assert "Partial analysis." in text and "Not evaluated" in text
    assert "check S3-07 not in this run" in text
    assert 'aria-current="page">Attack paths' in text

    exposure = client.get(f"/e/{slug}/exposure").text
    assert f"/e/{slug}/attack-paths?run=" in exposure


def test_detection_badges_and_kpi(client: TestClient, tmp_path: Path) -> None:
    """D-092: undetected paths get a badge, the KPI counts them, seen_by is listed."""
    slug = new_engagement(client)
    eng = engagement.load(tmp_path / "engagements" / slug)
    no_trail = outcome("CT-04", res("cloudtrail-region-coverage", "cov", reason="No trail."))
    synthetic_run(eng.path("runs"), no_trail)
    text = client.get(f"/e/{slug}/attack-paths").text
    assert text.count('class="tag bad ap-undetected"') == 2
    assert '<b class="num">2</b><span>Likely unnoticed</span>' in text
    assert "Would anyone notice?" in text
    assert "CloudTrail does not log management events in this region" in text
    assert "CloudTrail management events (not logged)" in text
    assert "Detection unknown</span>" not in text


def test_detection_unknown_badge(client: TestClient, tmp_path: Path) -> None:
    slug = new_engagement(client)
    eng = engagement.load(tmp_path / "engagements" / slug)
    synthetic_run(eng.path("runs"))  # no CloudTrail / GuardDuty checks ran
    text = client.get(f"/e/{slug}/attack-paths").text
    assert text.count('class="tag warn ap-detection-unknown"') == 2
    assert '<b class="num">0</b><span>Likely unnoticed</span>' in text
    assert "<span>Detection unknown</span>" in text


def test_attack_paths_page_for_old_runs(client: TestClient, tmp_path: Path) -> None:
    slug = new_engagement(client)
    run = tmp_path / "engagements" / slug / "runs" / "Acme" / "20260101T000000Z"
    run.mkdir(parents=True)
    (run / "summary.json").write_text(json.dumps({"run": {"client": "Acme"}, "checks": []}))
    page = client.get(f"/e/{slug}/attack-paths").text
    assert "no attack-path analysis" in page
    assert "not produced by this scan" in client.get(f"/e/{slug}/results").text


def test_attack_paths_page_without_runs(client: TestClient) -> None:
    slug = new_engagement(client)
    assert "No scans yet" in client.get(f"/e/{slug}/attack-paths").text


def test_role_chains_section(client: TestClient, tmp_path: Path) -> None:
    """Role chains from the IAM analysis (D-091) render, with chain paths in the list."""
    slug = new_engagement(client)
    eng = engagement.load(tmp_path / "engagements" / slug)
    session = AccountSession(boto3.Session(region_name="us-east-1"), name="test")
    run = make_run()
    cache = CollectorCache()
    roles = [
        trusted("hop-role", trust({"AWS": arn("user", "dev")}), policies=(assume_on(),)),
        trusted("vault-admin", trust({"AWS": ROOT}), admin=True),
    ]
    with_iam(cache, session, run, users=[user("dev")], roles=roles)
    ap.attack_paths(run, ctx(cache))
    write_run(run, eng.path("runs"), timestamp="20261102T000000Z")

    text = client.get(f"/e/{slug}/attack-paths").text
    assert 'id="role-chains"' in text and "Role chains" in text
    assert "dev -&gt; hop-role -&gt; vault-admin" in text
    assert "Non-admin principal reaches an administrator role through a role chain" in text
    assert "account_root" in text


def test_no_role_chains_section_without_chains(client: TestClient, tmp_path: Path) -> None:
    slug = new_engagement(client)
    eng = engagement.load(tmp_path / "engagements" / slug)
    synthetic_run(eng.path("runs"))
    assert 'id="role-chains"' not in client.get(f"/e/{slug}/attack-paths").text
