"""Web UI for the feature batch (D-080): Organizations access, context and mutelist
editors, results with severity / mute / accounts / exposure, and the compare page."""

from __future__ import annotations

import json
import time
from datetime import date
from pathlib import Path
from typing import Any

import boto3
import pytest
from fastapi.testclient import TestClient

from awsccr import engagement
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.config import ChecksConfig
from awsccr.core.models import CheckResult
from awsccr.core.registry import RegisteredCheck
from awsccr.core.runner import AccountTarget, execute
from awsccr.core.session import AccountSession
from awsccr.core.targets import AccountFailure, ExpandedTargets, SkippedTarget, apply_expansion
from awsccr.reporting.output import write_run
from tests.helpers import make_entry
from tests.web.test_app import connect, new_engagement, post

ACCT = "123456789012"


@pytest.fixture
def client(aws: None, tmp_path: Path) -> TestClient:
    from awsccr.web.app import create_app

    return TestClient(create_app(tmp_path / "engagements"), follow_redirects=False)


def eng_of(tmp_path: Path, slug: str) -> engagement.Engagement:
    return engagement.load(tmp_path / "engagements" / slug)


def wait(client: TestClient, slug: str) -> Any:
    job = client.app.state.ccr.jobs[slug]  # type: ignore[attr-defined]
    for _ in range(400):
        if job.status != "running":
            break
        time.sleep(0.05)
    return job


# --------------------------------------------------------------------- organizations


def make_org() -> dict[str, str]:
    org = boto3.client("organizations", region_name="us-east-1")
    org.create_organization(FeatureSet="ALL")
    for name in ("member-a", "member-b"):
        org.create_account(AccountName=name, Email=f"{name}@example.com")
    return {a["Name"]: a["Id"] for a in org.list_accounts()["Accounts"]}


def test_org_access_confirm_and_scan(client: TestClient, tmp_path: Path) -> None:
    ids = make_org()
    slug = new_engagement(client)
    r = connect(client, slug, method="org", member_role_name="AuditRole", include_management="1")
    assert r.status_code == 303
    page = client.get(f"/e/{slug}/access").text
    assert "Connected to an organization" in page
    assert "member-a" in page and "member-b" in page and ids["member-a"] in page
    assert "Yes, scan the ticked accounts" in page
    assert client.get(f"/e/{slug}/scope").status_code == 303  # not confirmed yet

    # Nothing ticked: refused.
    r = post(client, f"/e/{slug}/access/confirm")
    assert r.status_code == 200 and "Tick at least one account" in r.text
    # Untick member-b.
    r = post(client, f"/e/{slug}/access/confirm", accounts=[ACCT, ids["member-a"]])
    assert r.status_code == 303
    access = client.app.state.ccr.access[slug]  # type: ignore[attr-defined]
    assert access.confirmed and access.org_accounts == sorted([ACCT, ids["member-a"]])
    assert "org, 2 accounts" in client.get(f"/e/{slug}/scope").text

    post(client, f"/e/{slug}/run", services="guardduty", regions="us-east-1")
    job = wait(client, slug)
    assert job.status == "done", job.events
    log = "\n".join(job.events)
    assert "Accounts to scan: 2" in log and "1 skipped" in log

    summary = json.loads((eng_of(tmp_path, slug).runs()[-1] / "summary.json").read_text())
    by_id = {a["account_id"]: a for a in summary["accounts_status"]["accounts"]}
    assert by_id[ids["member-a"]]["status"] == "SCANNED"
    assert by_id[ids["member-b"]]["status"] == "SKIPPED"
    assert by_id[ids["member-b"]]["reason"] == "in exclude_accounts"

    results = client.get(f"/e/{slug}/results").text
    assert "Accounts" in results and "SKIPPED" in results and "member-b" in results
    filtered = client.get(f"/e/{slug}/results", params={"account": ids["member-a"]}).text
    assert f"account {ids['member-a']}" in filtered and "GUARDDUTY-01" in filtered.upper()

    meta = eng_of(tmp_path, slug).meta["scope"]
    assert meta["method"] == "organization" and meta["member_role_name"] == "AuditRole"
    assert sorted(meta["accounts"]) == sorted([ACCT, ids["member-a"]])
    assert "external_id" not in meta
    # Evidence capture runs with one account's credentials: not offered for organizations.
    assert (
        post(client, f"/e/{slug}/ai/evidence").headers["location"].startswith(f"/e/{slug}/ai?xerr=")
    )


def test_org_errors_are_shown(client: TestClient) -> None:
    slug = new_engagement(client)
    r = connect(client, slug, method="org", member_role_name="arn:aws:iam::x:role/R")
    assert r.status_code == 200 and "must be a role name" in r.text
    r = connect(client, slug, method="org", member_role_name="Audit", include_accounts="12345")
    assert r.status_code == 200 and "not 12-digit account IDs" in r.text
    # Not in an organization: a clear error, nothing connected.
    r = connect(client, slug, method="org", member_role_name="Audit")
    assert r.status_code == 200 and "Could not list the organization" in r.text
    assert slug not in client.app.state.ccr.access  # type: ignore[attr-defined]


def test_org_member_failure_is_logged_and_listed(
    client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ids = make_org()
    from awsccr.core import targets

    real = targets.assume_from

    def flaky(base: AccountSession, role_arn: str, **kw: Any) -> AccountSession:
        if ids["member-b"] in role_arn:
            raise RuntimeError("AccessDenied on sts:AssumeRole")
        return real(base, role_arn, **kw)

    monkeypatch.setattr(targets, "assume_from", flaky)
    slug = new_engagement(client)
    connect(client, slug, method="org", member_role_name="AuditRole", include_management="1")
    post(client, f"/e/{slug}/access/confirm", accounts=list(ids.values()))
    post(client, f"/e/{slug}/run", services="guardduty", regions="us-east-1")
    job = wait(client, slug)
    assert job.status == "done", job.events
    assert any("ACCOUNT NOT SCANNED: member-b" in e for e in job.events)
    results = client.get(f"/e/{slug}/results").text
    assert "1 account(s) could not be scanned" in results and "TargetException" in results


def test_plain_access_still_single_target(client: TestClient, tmp_path: Path) -> None:
    slug = new_engagement(client)
    connect(client, slug)
    post(client, f"/e/{slug}/access/confirm")
    post(client, f"/e/{slug}/run", services="guardduty", regions=["us-east-1", "xx-nowhere-1"])
    job = wait(client, slug)
    assert job.status == "done", job.events
    assert any("regions not enabled, skipped: xx-nowhere-1" in e for e in job.events)
    summary = json.loads((eng_of(tmp_path, slug).runs()[-1] / "summary.json").read_text())
    assert "accounts_status" not in summary  # plain targets: output unchanged
    assert eng_of(tmp_path, slug).meta["scope"]["method"] == "profile"


# --------------------------------------------------------------------- scope editors


def confirmed(client: TestClient) -> str:
    slug = new_engagement(client)
    connect(client, slug)
    post(client, f"/e/{slug}/access/confirm")
    return slug


def test_context_editor_validates_saves_and_archives(client: TestClient, tmp_path: Path) -> None:
    slug = confirmed(client)
    root = eng_of(tmp_path, slug).root
    page = client.get(f"/e/{slug}/scope").text
    assert "Client context" in page and "Accepted risks" in page
    assert "# environment: production" in page  # commented example, feature off

    # Untouched commented example: stays off, no file created.
    r = post(client, f"/e/{slug}/optional-config/context", content="# nothing\n")
    assert r.status_code == 303 and not (root / "context.yaml").exists()

    r = post(client, f"/e/{slug}/optional-config/context", content="environment: prod\n")
    assert r.status_code == 200 and "Not valid" in r.text and "environment must be one of" in r.text
    assert "environment: prod" in r.text and not (root / "context.yaml").exists()

    r = post(client, f"/e/{slug}/optional-config/context", content="environment: production\n")
    assert r.status_code == 303 and (root / "context.yaml").is_file()
    assert eng_of(tmp_path, slug).post_options().context_path is not None
    assert "environment production" in client.get(f"/e/{slug}/scope").text

    # Empty content turns it off; the old file is kept, never deleted.
    r = post(client, f"/e/{slug}/optional-config/context", content="")
    assert r.status_code == 303 and not (root / "context.yaml").exists()
    [archived] = list(root.glob("context.yaml.off-*"))
    assert "production" in archived.read_text()
    assert eng_of(tmp_path, slug).post_options().context_path is None


def test_mutelist_editor(client: TestClient, tmp_path: Path) -> None:
    slug = confirmed(client)
    root = eng_of(tmp_path, slug).root
    bad = "- check: NOPE-99\n  resource: x\n  reason: r\n  approved_by: a\n  expires: 2099-01-01\n"
    r = post(client, f"/e/{slug}/optional-config/mutelist", content=bad)
    assert r.status_code == 200 and "not in the checks catalog" in r.text
    assert not (root / "mutelist.yaml").exists()
    r = post(client, f"/e/{slug}/optional-config/mutelist", content="check: EC2-04\n")
    assert r.status_code == 200 and "YAML list" in r.text
    good = bad.replace("NOPE-99", "EC2-04")
    r = post(client, f"/e/{slug}/optional-config/mutelist", content=good)
    assert r.status_code == 303 and (root / "mutelist.yaml").read_text() == good
    assert "1 entry" in client.get(f"/e/{slug}/scope").text
    assert post(client, f"/e/{slug}/optional-config/other", content="x").status_code == 404


# --------------------------------------------------------------------- results


class Ec2(Check):
    id = "EC2-04"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        bad = ctx.resource("instance", name="web", id="i-1", compliant=False, reason="optional")
        bad.severity, bad.severity_source = "High", "context"
        result.add(bad)
        result.add(ctx.resource("instance", name="db", id="i-2", compliant=False, reason="opt"))
        result.add(ctx.resource("instance", name="ok", id="i-3", compliant=True))
        return result


def synthetic_run(
    eng: engagement.Engagement, session: AccountSession, *, mute: bool, timestamp: str
) -> Path:
    (eng.root / "context.yaml").write_text("environment: production\n")
    if mute:
        (eng.root / "mutelist.yaml").write_text(
            "- check: EC2-04\n  resource: i-1\n  reason: ticket SEC-1\n"
            "  approved_by: Client CISO\n  expires: 2099-12-31\n"
        )
    registered = [RegisteredCheck(check=Ec2(), entry=make_entry("EC2-04"), module="x")]  # type: ignore[arg-type]
    post_opts = eng.post_options()
    post_opts.today = date(2026, 11, 1)
    result = execute(
        registered,
        [AccountTarget(session, ["us-east-1"])],
        client=eng.client,
        config=ChecksConfig(),
        post=post_opts,
    )
    expanded = ExpandedTargets(
        account_targets=[AccountTarget(session, ["us-east-1"])],
        failures=[AccountFailure("", "acct-broken", "AccessDenied", "cannot assume", "org")],
        skipped=[SkippedTarget("", "acct-closed", "account state is SUSPENDED", "org")],
    )
    apply_expansion(result, expanded)
    result.artifacts["exposure"]["resources"].append(
        {
            "resource_type": "instance",
            "resource_name": "web-public",
            "resource_id": "i-1",
            "resource_arn": "",
            "account_id": ACCT,
            "region": "us-east-1",
            "exposure_type": "public_ip",
            "endpoint": "203.0.113.10",
            "open_ports": ["tcp/22 from 0.0.0.0/0"],
            "open_ports_text": "tcp/22 from 0.0.0.0/0",
            "auth": "",
            "related_check_ids": ["EC2-04"],
            "related_checks": "EC2-04",
            "notes": "",
        }
    )
    return write_run(result, eng.path("runs"), timestamp=timestamp)


def test_results_show_severity_mute_accounts_and_exposure(
    client: TestClient, tmp_path: Path, session: AccountSession
) -> None:
    slug = new_engagement(client)
    eng = eng_of(tmp_path, slug)
    synthetic_run(eng, session, mute=True, timestamp="20261101T000000Z")

    page = client.get(f"/e/{slug}/results").text
    assert "1 muted" in page  # one of two vulnerable resources is an accepted risk
    assert "1 account(s) could not be scanned" in page and "acct-broken" in page
    assert "SKIPPED" in page and "acct-closed" in page and "SUSPENDED" in page
    assert "environment" in page and "production" in page and "still TBD" in page
    assert "1 active of 1 entry" in page
    assert "partial:" in page  # exposure coverage gaps are flagged on the results page

    detail = client.get(f"/e/{slug}/check/EC2-04").text
    assert "MUTED until 2099-12-31" in detail and "ticket SEC-1" in detail
    assert "High · context" in detail

    exposure = client.get(f"/e/{slug}/exposure").text
    assert "web-public" in exposure and "203.0.113.10" in exposure and "tcp/22" in exposure
    assert "Partial inventory" in exposure and "Not collected" in exposure


def test_results_account_filter_and_fully_muted(
    client: TestClient, tmp_path: Path, session: AccountSession
) -> None:
    slug = new_engagement(client)
    eng = eng_of(tmp_path, slug)
    run = synthetic_run(eng, session, mute=True, timestamp="20261101T000000Z")
    summary = json.loads((run / "summary.json").read_text())
    summary["checks"][0]["fully_muted"] = True
    (run / "summary.json").write_text(json.dumps(summary))
    page = client.get(f"/e/{slug}/results").text
    assert "fully muted" in page
    filtered = client.get(f"/e/{slug}/results", params={"account": ACCT}).text
    assert f"account {ACCT}" in filtered and "EC2-04" in filtered
    # An unknown account filter is ignored rather than hiding everything.
    assert "EC2-04" in client.get(f"/e/{slug}/results", params={"account": "nope"}).text


def test_exposure_page_for_old_runs(client: TestClient, tmp_path: Path) -> None:
    slug = new_engagement(client)
    run = tmp_path / "engagements" / slug / "runs" / "Acme" / "20260101T000000Z"
    run.mkdir(parents=True)
    (run / "summary.json").write_text(json.dumps({"run": {"client": "Acme"}, "checks": []}))
    page = client.get(f"/e/{slug}/exposure").text
    assert "no exposure inventory" in page


# --------------------------------------------------------------------- compare


def test_compare_two_runs(client: TestClient, tmp_path: Path, session: AccountSession) -> None:
    slug = new_engagement(client)
    eng = eng_of(tmp_path, slug)
    assert "Two scans are needed" in client.get(f"/e/{slug}/compare").text
    base = synthetic_run(eng, session, mute=False, timestamp="20261101T000000Z")
    head = synthetic_run(eng, session, mute=True, timestamp="20261102T000000Z")
    assert "Compare with an earlier scan" in client.get(f"/e/{slug}/results").text

    page = client.get(f"/e/{slug}/compare").text
    assert "Still Open" in page and "EC2-04" in page and "(1 muted)" in page
    out = eng.path("work") / "diffs" / f"{base.name}__{head.name}"
    assert (out / "retest.md").is_file() and (out / "diff.csv").is_file()
    link = f"work/diffs/{base.name}__{head.name}/retest.md"
    assert link in page
    assert client.get(f"/e/{slug}/file", params={"path": link}).status_code == 200

    # Existing output is reused, never overwritten.
    (out / "retest.md").write_text("kept")
    client.get(f"/e/{slug}/compare")
    assert (out / "retest.md").read_text() == "kept"

    same = client.get(f"/e/{slug}/compare", params={"base": head.name, "head": head.name})
    assert "Pick two different scans" in same.text
    rev = client.get(f"/e/{slug}/compare", params={"base": head.name, "head": base.name})
    assert "base scan is newer" in rev.text
    assert client.get(f"/e/{slug}/compare", params={"base": "nope"}).status_code == 404
