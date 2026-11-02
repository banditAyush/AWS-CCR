"""HTML executive report (D-083): synthetic runs written by the real writers, no AWS."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from awsccr import engagement
from awsccr.cli import main
from awsccr.core.catalog import default_catalog
from awsccr.core.models import CheckError, CheckResult, Resource, Status
from awsccr.core.runner import CheckOutcome, RunInfo, RunResult
from awsccr.rating import resolve
from awsccr.reporting import html_report
from awsccr.reporting.output import write_run
from awsccr.reporting.runio import load_run
from tests.conftest import FAKE_ACCOUNT

ACCT = FAKE_ACCOUNT
REGION = "us-east-1"
T = "2026-01-01T00:00:00Z"
XSS = "<script>alert(1)</script>"


def res(rid: str, *, compliant: bool = False, mute: dict[str, Any] | None = None) -> Resource:
    r = Resource(
        resource_type="thing",
        name=rid,
        id=rid,
        account_id=ACCT,
        region=REGION,
        compliant=compliant,
        reason="bad." if not compliant else "ok.",
    )
    r.mute = mute
    return r


def outcome(
    check_id: str,
    *resources: Resource,
    status: Status | None = None,
    errors: int = 0,
    reason: str = "",
) -> CheckOutcome:
    entry = default_catalog().get(check_id)
    result = CheckResult(
        check_id=check_id,
        resources=list(resources),
        account_id=ACCT,
        region=REGION,
        errors=[CheckError("AccessDenied", "denied", ACCT, REGION)] * errors,
    )
    if status is None:
        status = Status.VULNERABLE if any(not r.compliant for r in resources) else Status.ERROR
    return CheckOutcome(entry, resolve(entry, None), status, reason, [result], T, T)


MUTE = {"reason": "Legacy bastion", "approved_by": "CISO Jane", "expires": "2027-01-31", "entry": 1}


def make_run(artifacts: bool = True) -> RunResult:
    info = RunInfo(
        client="Acme Corp",
        accounts=[{"name": "prod", "account_id": ACCT, "regions": [REGION]}],
        regions=[REGION],
        global_home_region=REGION,
        started_at=T,
        ended_at="2026-01-01T00:05:00Z",
        provenance={
            "tool_version": "0.1.0",
            "git_commit": "testcommit",
            "catalog_sha256": "c" * 64,
            "checks_config_sha256": "d" * 64,
        },
    )
    outcomes = [
        outcome("IAM-05", res(XSS), res("svc-deployer")),  # Critical
        outcome("IAM-06", res("admin-a"), res("admin-b", mute=MUTE)),  # High
        outcome("EC2-01", res("snap-0abc")),  # TBD
        outcome("EC2-11", res("ami-0abc")),  # Medium
        outcome(
            "EC2-06", res("key-ok", compliant=True), status=Status.NOT_VULNERABLE
        ),  # NOT_VULNERABLE
        outcome("S3-02", errors=2, reason="AccessDenied on ListBuckets"),  # ERROR
        outcome("CT-05", res("trail-hidden-zzz")),  # report: false
        outcome("IAM-07", status=Status.MANUAL_REVIEW),
        outcome("CT-03", res("trail-dup", mute=MUTE)),  # Informational, fully muted
    ]
    run = RunResult(info=info, outcomes=outcomes)
    run.check_extras["IAM-06"] = {"resources_muted": 1, "fully_muted": False}
    run.check_extras["CT-03"] = {"resources_muted": 1, "fully_muted": True}
    run.summary_extras["mutelist"] = {
        "sha256": "e" * 64,
        "evaluated_on": "2026-01-01",
        "entries": 2,
        "active": 1,
        "resources_muted": 2,
        "expired": [
            {"entry": 2, "check": "EC2-11", "resource": "ami-old*", "expires": "2025-06-30"}
        ],
        "unused": [],
    }
    run.summary_extras["accounts_status"] = {
        "accounts": [
            {"account_id": ACCT, "name": "prod", "status": "SCANNED", "status_counts": {}},
            {
                "account_id": "",
                "name": "sandbox",
                "status": "SKIPPED",
                "reason": "in exclude_accounts",
            },
        ],
        "totals": {"SCANNED": 1, "SKIPPED": 1},
    }
    if not artifacts:
        return run
    run.summary_extras["postprocess_errors"] = [
        {"step": "context_severity", "error": "ValueError: boom"}
    ]
    run.artifacts["exposure"] = {
        "resources": [
            {
                "resource_type": "ec2-instance",
                "resource_name": "bastion-01",
                "resource_id": "i-0aaa",
                "account_id": ACCT,
                "region": REGION,
                "exposure_type": "public_ip",
                "endpoint": "203.0.113.10",
                "open_ports": ["tcp/22 from 0.0.0.0/0"],
                "open_ports_text": "tcp/22 from 0.0.0.0/0",
            },
            {
                "resource_type": "elbv2",
                "resource_name": "web-alb",
                "resource_id": "web-alb",
                "account_id": ACCT,
                "region": REGION,
                "exposure_type": "internet_facing_lb",
                "endpoint": "web.example.com",
                "open_ports": [],
                "open_ports_text": "unknown",
            },
        ],
        "not_collected": [
            {
                "source": "rds",
                "account_id": ACCT,
                "region": REGION,
                "reason": "collector not used",
                "count": 1,
            }
        ],
        "errors": [],
        "counts": {"internet_facing_lb": 1, "public_ip": 1},
    }
    run.artifacts["iam_analysis"] = {
        "resources": [
            {
                "resource_type": "iam-user",
                "resource_name": "ci-bot",
                "resource_arn": f"arn:aws:iam::{ACCT}:user/ci-bot",
                "account_id": ACCT,
                "category": "privilege_escalation",
                "rule": "CreatePolicyVersion",
            },
            {
                "resource_type": "iam-role",
                "resource_name": "OpsAdmin",
                "resource_arn": f"arn:aws:iam::{ACCT}:role/OpsAdmin",
                "account_id": ACCT,
                "category": "full_admin",
                "rule": "full_admin",
            },
        ],
        "principals": [{"arn": "a"}, {"arn": "b"}, {"arn": "c"}],
        "admins": [
            {
                "principal_type": "role",
                "principal_name": "OpsAdmin",
                "principal_arn": f"arn:aws:iam::{ACCT}:role/OpsAdmin",
                "account_id": ACCT,
            }
        ],
        "accounts_analysed": [ACCT],
        "not_collected": [],
        "errors": [],
        "limitations": ["Permission boundaries and SCPs are not evaluated."],
        "counts": {"full_admin": 1, "privilege_escalation": 1},
    }
    run.artifacts["attack_paths"] = {
        "limitations": ["Paths are built only from collected data."],
        "resources": [
            {
                "id": "AP-0001",
                "rule": "ec2_ssh_admin_role",
                "severity": "Critical",
                "title": "Internet-reachable instance with an admin role",
                "narrative": "bastion-01 has SSH open to the internet and runs as OpsAdmin.",
                "account_id": ACCT,
                "region": REGION,
                "includes_accepted_risk": False,
                "steps": [
                    {
                        "stage": "entry",
                        "resource_name": "bastion-01",
                        "resource_type": "ec2-instance",
                        "evidence": "tcp/22 open to 0.0.0.0/0",
                    },
                    {
                        "stage": "impact",
                        "resource_name": "OpsAdmin",
                        "resource_type": "iam-role",
                        "evidence": "AdministratorAccess",
                    },
                ],
                "related_check_ids": ["EC2-04"],
                "undetected": True,
                "detection_unknown": False,
                "detection": {
                    "summary": "Likely unnoticed: CloudTrail does not log management events "
                    "in this region."
                },
            },
            {
                "id": "AP-0002",
                "rule": "public_snapshot",
                "severity": "Medium",
                "title": "Public snapshot",
                "narrative": "snap-0abc is public.",
                "account_id": ACCT,
                "region": REGION,
                "steps": [],
                "undetected": False,
                "detection_unknown": True,
            },
        ],
        "not_evaluated": [
            {"rule": "lambda_url", "severity": "High", "title": "Public Lambda URL", "gaps": [{}]}
        ],
        "rules": [{}, {}, {}],
        "counts": {"Critical": 1, "Medium": 1},
    }
    return run


def write(tmp_path: Path, artifacts: bool = True, ts: str = "20260101T000000Z") -> Path:
    return write_run(make_run(artifacts), tmp_path / "out", timestamp=ts)


def text_of(html: str) -> str:
    """Visible text, roughly: tags removed, whitespace collapsed."""
    no_style = re.sub(r"<style.*?</style>", " ", html, flags=re.S)
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", no_style))


# ------------------------------------------------------------------ content


def test_full_report_sections(tmp_path: Path) -> None:
    html = html_report.build_report(load_run(write(tmp_path)))
    text = text_of(html)
    for heading in (
        "Executive summary",
        "Top risks",
        "Findings by service",
        "Exposure and identity",
        "Accepted risks",
        "Coverage and limitations",
        "Appendix",
        "Prepared with aws-ccr · banditAyush",
    ):
        assert heading in text, heading
    assert "Acme Corp" in text and ACCT in text and REGION in text
    assert "testcommit" in text and "c" * 64 in text  # provenance
    # Findings are ordered by severity: Critical, High, TBD (options), Medium.
    order = [text.index(cid) for cid in ("IAM-05", "IAM-06", "EC2-01", "EC2-11")]
    assert order == sorted(order)
    assert "Severity to be confirmed" in text
    # Executive bullets.
    assert "rated Critical" in text and "rated High" in text
    assert "SSH or RDP open to the internet" in text
    assert "2 attack paths" in text
    assert "Coverage gaps:" in text and "not clean" in text
    # Attack path narrative and steps.
    assert "bastion-01 has SSH open to the internet" in text
    # Exposure / IAM summaries.
    assert "admin port" in text and "Full administrators" in text and "ci-bot" in text
    # Accepted risks: reason, approver, expiry; expired entry listed.
    assert "Legacy bastion" in text and "CISO Jane" in text and "2027-01-31" in text
    assert "ami-old*" in text and "2025-06-30" in text
    # Coverage: error check, skipped account, uncollected source, rule not evaluated,
    # post-process failure, manual review.
    assert "AccessDenied on ListBuckets" in text
    assert "sandbox" in text and "in exclude_accounts" in text
    assert "collector not used" in text and "Public Lambda URL" in text
    assert "ValueError: boom" in text
    assert "IAM-07" in text and "need manual review" in text.lower()


def test_undetected_paths_marked_and_counted(tmp_path: Path) -> None:
    """D-092: undetected paths are tagged and the executive summary gives the count."""
    data = html_report.report_data(load_run(write(tmp_path)))
    attack = data["attack"]
    assert attack["undetected"] == 1 and attack["detection_unknown"] == 1
    assert [p["undetected"] for p in attack["major"]] == [True]
    bullet = next(b for b in data["bullets"] if "attack path" in b)
    assert "1 of them would likely go unnoticed" in bullet
    assert "for 1, the logging and detection checks did not run" in bullet
    html = html_report.build_report(load_run(tmp_path / "out" / "Acme-Corp" / "20260101T000000Z"))
    text = text_of(html)
    assert "likely unnoticed" in text and "detection unknown" in text
    assert "CloudTrail does not log management events in this region" in text
    assert '<span class="tag unnoticed">' in html


def test_older_paths_without_detection_add_no_sentence() -> None:
    attack = html_report.attack_summary(
        {"resources": [{"id": "AP-1", "severity": "High", "title": "x"}]}
    )
    assert attack is not None and attack["has_detection"] is False
    assert html_report._detection_sentence(attack) == ""


def test_report_false_excluded_from_findings(tmp_path: Path) -> None:
    data = html_report.report_data(load_run(write(tmp_path)))
    assert "CT-05" not in {f["check_id"] for f in data["findings"]}
    assert [c["check_id"] for c in data["not_reported"]] == ["CT-05"]
    html = html_report.build_report(load_run(tmp_path / "out" / "Acme-Corp" / "20260101T000000Z"))
    assert "trail-hidden-zzz" not in html  # its resources never appear
    assert "Run but not reported per tracker" in text_of(html)


def test_kpis_and_heatmap(tmp_path: Path) -> None:
    data = html_report.report_data(load_run(write(tmp_path)))
    kpi = data["kpi"]
    assert kpi["checks_run"] == 9 and kpi["not_reported"] == 1
    assert kpi["vulnerable"] == 5  # IAM-05, IAM-06, EC2-01, EC2-11, CT-03
    assert kpi["errors"] == 1 and kpi["manual"] == 1
    assert kpi["by_severity"]["Critical"] == 1 and kpi["by_severity"]["TBD"] == 1
    rows = {r["service"]: r for r in data["heatmap"]["rows"]}
    assert rows["IAM"]["total"] == 2 and rows["EC2"]["total"] == 2
    tbd = next(f for f in data["findings"] if f["check_id"] == "EC2-01")
    assert tbd["severity_label"] == "Severity to be confirmed" and tbd["options_text"]
    muted = next(f for f in data["findings"] if f["check_id"] == "CT-03")
    assert muted["fully_muted"] and muted["names"] == ["trail-dup (accepted risk)"]
    assert 3 <= len(data["bullets"]) <= 5


def test_older_run_without_artifacts_says_not_available(tmp_path: Path) -> None:
    run_dir = write(tmp_path, artifacts=False)
    for name in ("exposure", "iam_analysis", "attack_paths"):
        assert not (run_dir / f"{name}.json").exists()
    text = text_of(html_report.build_report(load_run(run_dir)))
    assert text.count("Not available for this scan") >= 3
    assert "Attack-path analysis is not available for this scan" in text
    assert "does not mean nothing is exposed" in text
    assert "No attack paths were found" not in text


def test_minimal_summary_only_run(tmp_path: Path) -> None:
    """A very old run: summary.json with almost nothing in it still renders."""
    run_dir = tmp_path / "old"
    run_dir.mkdir()
    (run_dir / "summary.json").write_text(json.dumps({"run": {"client": "Old"}, "checks": []}))
    text = text_of(html_report.build_report(load_run(run_dir)))
    assert "Old" in text and "Not available for this scan" in text


def test_html_is_escaped(tmp_path: Path) -> None:
    html = html_report.build_report(load_run(write(tmp_path)), title="<b>Q1 & co</b>")
    assert XSS not in html and "<script" not in html.lower()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;b&gt;Q1 &amp; co&lt;/b&gt;" in html


def test_self_contained(tmp_path: Path) -> None:
    html = html_report.build_report(load_run(write(tmp_path)))
    assert not re.search(r"""(?:src|href|action)\s*=\s*["']?\s*(?:https?:)?//""", html, re.I)
    assert not re.search(r"@import|url\(\s*['\"]?(?:https?:)?//", html, re.I)
    assert "<link" not in html.lower() and "<img" not in html.lower()
    assert "<script" not in html.lower()  # no JavaScript at all
    hrefs = re.findall(r'href="([^"]*)"', html)
    assert hrefs and all(h.startswith("#") for h in hrefs)
    assert "@page" in html and "prefers-color-scheme: dark" in html


# ------------------------------------------------------------------ CLI


def test_cli_run_out_and_force(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    run_dir = write(tmp_path)
    assert main(["report-html", "--run", str(run_dir)]) == 0
    default = run_dir / "executive_report.html"
    assert default.is_file() and "Acme Corp" in default.read_text()
    default.write_text("keep me")
    assert main(["report-html", "--run", str(run_dir)]) == 2
    assert "already exists" in capsys.readouterr().err
    assert default.read_text() == "keep me"
    assert main(["report-html", "--run", str(run_dir), "--force", "--title", "Custom T"]) == 0
    assert "Custom T" in default.read_text()
    out = tmp_path / "elsewhere" / "r.html"
    assert main(["report-html", "--run", str(run_dir), "--out", str(out)]) == 0
    assert out.is_file()
    assert main(["report-html"]) == 2
    assert "give --run or --engagement" in capsys.readouterr().err


def test_cli_engagement_default(tmp_path: Path) -> None:
    eng = engagement.create(tmp_path / "eng", "Acme Corp")
    assert main(["report-html", "--engagement", str(eng.root)]) == 2  # no runs yet
    run_dir = write_run(make_run(), eng.path("runs"), timestamp="20260102T000000Z")
    assert main(["report-html", "--engagement", str(eng.root)]) == 0
    target = eng.path("exports") / f"executive_report_{run_dir.name}.html"
    assert target.is_file()
    assert main(["report-html", "--engagement", str(eng.root)]) == 2  # no overwrite
    assert main(["report-html", "--engagement", str(eng.root), "--force"]) == 0


# ------------------------------------------------------------------ UI


def test_ui_generate_download_and_open(tmp_path: Path) -> None:
    from awsccr.web.app import create_app
    from tests.web.test_app import post

    eng = engagement.create(tmp_path / "engagements" / "acme", "Acme Corp")
    client = TestClient(create_app(tmp_path / "engagements"), follow_redirects=False)
    page = client.get("/e/acme/downloads").text
    assert "Generate executive report" not in page  # no scans yet
    assert post(client, "/e/acme/report-html").status_code == 400

    run_dir = write_run(make_run(), eng.path("runs"), timestamp="20260102T000000Z")
    page = client.get("/e/acme/downloads").text
    assert "Generate executive report (HTML)" in page and "real identifiers" in page
    assert "Print" in page and "Save as PDF" in page
    r = post(client, "/e/acme/report-html")
    assert r.status_code == 303 and r.headers["location"] == "/e/acme/downloads"
    name = f"executive_report_{run_dir.name}.html"
    assert (eng.path("exports") / name).is_file()
    page = client.get("/e/acme/downloads").text
    assert f"path=exports/{name}" in page and f"path=exports/{name}&amp;inline=1" in page
    assert 'target="_blank"' in page

    dl = client.get("/e/acme/file", params={"path": f"exports/{name}"})
    assert dl.status_code == 200 and dl.headers["content-type"].startswith("text/html")
    assert dl.headers["content-disposition"].startswith("attachment")
    view = client.get("/e/acme/file", params={"path": f"exports/{name}", "inline": "1"})
    assert view.status_code == 200 and view.headers["content-type"].startswith("text/html")
    assert view.headers["content-disposition"].startswith("inline")
    csp = view.headers["content-security-policy"]
    assert "default-src 'none'" in csp and "sandbox" in csp
    assert "Acme Corp" in view.text
    # Regenerating overwrites the same export (same run).
    assert post(client, "/e/acme/report-html").status_code == 303
