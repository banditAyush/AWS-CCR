"""Web UI: attack signals tab (D-090) with a synthetic run."""

from __future__ import annotations

import json
from pathlib import Path

import boto3
import pytest
from fastapi.testclient import TestClient

from awsccr import engagement
from awsccr.core.collector import CollectorCache
from awsccr.core.session import AccountSession
from awsccr.reporting.output import write_run
from awsccr.services.ec2.collector import Ec2Collector
from awsccr.services.iam.collector import IamCollector
from awsccr.shared import attack_signals as sig
from awsccr.shared import iam_analysis as ia
from awsccr.shared.iam_policy import AuthorizationDetails
from tests.shared.test_attack_paths import ctx, make_run
from tests.shared.test_attack_signals import GH_ARN, instance, role, trust, web_identity
from tests.web.test_app import new_engagement

REGION = "us-east-1"


@pytest.fixture
def client(aws: None, tmp_path: Path) -> TestClient:
    from awsccr.web.app import create_app

    return TestClient(create_app(tmp_path / "engagements"), follow_redirects=False)


def synthetic_run(runs: Path) -> Path:
    session = AccountSession(boto3.Session(region_name=REGION), name="test", home_region=REGION)
    cache = CollectorCache()
    details = AuthorizationDetails(
        users=[], roles=[role("acme-gh-deploy", trust(web_identity(GH_ARN)))], groups=[]
    )
    cache.get(IamCollector, session, REGION).memo(ia.MEMO_KEY, lambda: details)
    cache.get(Ec2Collector, session, REGION).memo("instances", lambda: [instance(2)])
    run = make_run()
    sig.attack_signals(run, ctx(cache))
    return write_run(run, runs, timestamp="20261101T000000Z")


def test_attack_signals_page(client: TestClient, tmp_path: Path) -> None:
    slug = new_engagement(client)
    eng = engagement.load(tmp_path / "engagements" / slug)
    synthetic_run(eng.path("runs"))

    results = client.get(f"/e/{slug}/results").text
    assert f"/e/{slug}/attack-signals?run=" in results  # the tab
    assert "Attack signals" in results and "(2, partial)" in results

    page = client.get(f"/e/{slug}/attack-signals")
    assert page.status_code == 200
    text = page.text
    assert 'aria-current="page">Attack signals' in text
    assert "acme-gh-deploy" in text and sig.OIDC_NO_SUB in text
    assert '<span class="tag ap-tag ap-sev-critical">Critical</span>' in text
    assert "ATK-IA-005" in text
    assert f"/e/{slug}/check/EC2-04?run=20261101T000000Z" in text
    assert text.index("acme-gh-deploy") < text.index("i-0123456789abcdef0")  # Critical first
    assert "Partial analysis." in text and "lambda_functions" in text
    assert "Not collected" in text and "Collection errors" in text

    for tab in ("exposure", "attack-paths", "api-calls", "inventory"):
        assert f"/e/{slug}/attack-signals?run=" in client.get(f"/e/{slug}/{tab}").text, tab


def test_attack_signals_page_for_old_runs(client: TestClient, tmp_path: Path) -> None:
    slug = new_engagement(client)
    run = tmp_path / "engagements" / slug / "runs" / "Acme" / "20260101T000000Z"
    run.mkdir(parents=True)
    (run / "summary.json").write_text(json.dumps({"run": {"client": "Acme"}, "checks": []}))
    page = client.get(f"/e/{slug}/attack-signals").text
    assert "This scan has no attack signals (older version)" in page


def test_attack_signals_page_without_runs(client: TestClient) -> None:
    slug = new_engagement(client)
    assert "No scans yet" in client.get(f"/e/{slug}/attack-signals").text
