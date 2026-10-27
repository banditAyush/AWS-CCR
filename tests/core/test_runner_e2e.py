"""End-to-end: dummy checks through the planner, runner and writers."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import ClassVar

from awsccr.core.aws_helpers import AccessDenied
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.catalog import RatingOption
from awsccr.core.config import ChecksConfig
from awsccr.core.models import CheckResult, Scope, Status
from awsccr.core.registry import RegisteredCheck
from awsccr.core.runner import AccountTarget, execute, plan
from awsccr.core.session import AccountSession
from awsccr.reporting.csv_writer import COLUMNS
from awsccr.reporting.output import write_run
from tests.helpers import make_entry


class Regional(Check):
    id = "EC2-04"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        result.add(
            ctx.resource(
                "instance",
                name="web",
                id="i-1",
                compliant=False,
                reason="HttpTokens is optional",
                details={"nested": {"a": 1}},
            )
        )
        result.add(ctx.resource("instance", name="=cmd()", id="i-2", compliant=True))
        result.evidence["defaults"] = {"HttpTokens": "optional"}
        return result


class Global(Check):
    id = "IAM-14"

    def run(self, ctx: CheckContext) -> CheckResult:
        assert ctx.region is None
        assert ctx.api_region == "us-east-1"
        result = ctx.result()
        result.add(ctx.resource("group", name="g", id="g", compliant=True))
        return result


class Boom(Check):
    id = "EC2-06"

    def run(self, ctx: CheckContext) -> CheckResult:
        raise RuntimeError(f"bad thing password=hunter2hunter2 in {ctx.region}")


class Denied(Check):
    id = "EC2-10"

    def run(self, ctx: CheckContext) -> CheckResult:
        raise AccessDenied("ec2", "DescribeInstances", "UnauthorizedOperation", "not allowed")


class Empty(Check):
    id = "EC2-11"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        result.note("No instances found.")
        return result


class WithPass(Check):
    id = "WAF-01"
    global_pass: ClassVar[bool] = True

    def run(self, ctx: CheckContext) -> CheckResult:
        return ctx.result()


TBD_RATINGS = (
    RatingOption("Public", "High", "High", "High"),
    RatingOption("Private", "Low", "Low", "Low"),
)


def reg(check: Check, **kw: object) -> RegisteredCheck:
    return RegisteredCheck(check=check, entry=make_entry(check.id, **kw), module="x")  # type: ignore[arg-type]


def checks() -> list[RegisteredCheck]:
    return [
        reg(Regional(), severity="TBD", ratings=TBD_RATINGS),
        reg(
            Global(),
            scope=Scope.GLOBAL,
            module_name="unused_iam_groups",
            service="IAM",
            prefix="IAM",
        ),
        reg(Boom(), module_name="unused_ec2_key_pairs"),
        reg(Denied(), module_name="instance_termination_protection_disabled", report=False),
        reg(Empty(), module_name="unverified_ami_in_use"),
    ]


def test_plan_global_once_regional_per_region(session: AccountSession) -> None:
    target = AccountTarget(session, ["us-east-1", "eu-west-1"])
    tasks = plan(
        [*checks(), reg(WithPass(), module_name="waf_is_not_in_use", service="WAF", prefix="WAF")],
        [target],
    )
    by_id: dict[str, list[str | None]] = {}
    for t in tasks:
        by_id.setdefault(t.registered.entry.check_id, []).append(t.region)
    assert by_id["IAM-14"] == [None]
    assert by_id["EC2-04"] == ["us-east-1", "eu-west-1"]
    assert by_id["WAF-01"] == ["us-east-1", "eu-west-1", None]


def test_end_to_end(session: AccountSession, tmp_path: Path) -> None:
    target = AccountTarget(session, ["us-east-1", "eu-west-1"], skipped_regions=["xx-1"])
    run = execute(checks(), [target], client="Acme Corp", config=ChecksConfig(), concurrency=4)
    status = {o.entry.check_id: o.status for o in run.outcomes}
    assert status == {
        "EC2-04": Status.VULNERABLE,
        "IAM-14": Status.NOT_VULNERABLE,
        "EC2-06": Status.ERROR,
        "EC2-10": Status.ERROR,
        "EC2-11": Status.NOT_APPLICABLE,
    }
    run_dir = write_run(run, tmp_path, timestamp="20260101T000000Z")
    assert run_dir == tmp_path / "Acme-Corp" / "20260101T000000Z"

    folder = run_dir / "ec2" / "imdsv2_not_enabled"
    for name in ("all_resources", "vulnerable_resources"):
        assert (folder / f"{name}.json").exists() and (folder / f"{name}.csv").exists()
    doc = json.loads((folder / "all_resources.json").read_text())
    assert doc["status"] == "VULNERABLE"
    assert doc["check"]["severity"] == "TBD"
    assert [o["severity"] for o in doc["check"]["rating_options"]] == ["High", "Low"]
    assert doc["counts"] == {"resources_evaluated": 4, "resources_vulnerable": 2, "errors": 0}
    assert doc["resources"][0]["details"] == {"nested": {"a": 1}}
    assert doc["run"]["accounts"][0]["skipped_regions"] == ["xx-1"]
    assert len(doc["evidence"]) == 2
    vuln = json.loads((folder / "vulnerable_resources.json").read_text())
    assert {r["compliant"] for r in vuln["resources"]} == {False}

    with (folder / "all_resources.csv").open(newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert list(rows[0].keys()) == COLUMNS
    assert {r["status"] for r in rows} == {"VULNERABLE", "NOT_VULNERABLE"}
    assert {r["region"] for r in rows} == {"us-east-1", "eu-west-1"}
    assert {r["severity"] for r in rows} == {"TBD"}
    assert "'=cmd()" in {r["resource_name"] for r in rows}  # formula neutralised
    # stable ordering: eu-west-1 before us-east-1
    assert [r["region"] for r in rows] == sorted(r["region"] for r in rows)

    gfolder = run_dir / "iam" / "unused_iam_groups"
    with (gfolder / "all_resources.csv").open(newline="") as fh:
        assert [r["region"] for r in csv.DictReader(fh)] == ["global"]

    boom = json.loads((run_dir / "ec2" / "unused_ec2_key_pairs" / "all_resources.json").read_text())
    assert boom["status"] == "ERROR"
    assert boom["errors"][0]["error_type"] == "CheckException"
    assert "hunter2hunter2" not in json.dumps(boom)

    denied = json.loads(
        (
            run_dir / "ec2" / "instance_termination_protection_disabled" / "all_resources.json"
        ).read_text()
    )
    assert denied["report"] is False and denied["check"]["report"] is False
    assert denied["errors"][0]["error_type"] == "AccessDenied"
    assert denied["errors"][0]["operation"] == "DescribeInstances"
    assert denied["resources"] == []

    empty = json.loads(
        (run_dir / "ec2" / "unverified_ami_in_use" / "all_resources.json").read_text()
    )
    assert "No instances found." in empty["status_reason"]

    summary = json.loads((run_dir / "summary.json").read_text())
    ops = json.loads((run_dir / "operations.json").read_text())["operations"]
    assert [(o["service"], o["method"]) for o in ops] == [("sts", "get_caller_identity")]
    assert summary["status_counts"] == {
        "ERROR": 2,
        "NOT_APPLICABLE": 1,
        "NOT_VULNERABLE": 1,
        "VULNERABLE": 1,
    }
    flagged = {c["check_id"]: c["report"] for c in summary["checks"]}
    assert flagged["EC2-10"] == "false"
    with (run_dir / "summary.csv").open(newline="") as fh:
        srows = list(csv.DictReader(fh))
    assert [r["check_id"] for r in srows] == ["EC2-04", "IAM-14", "EC2-06", "EC2-10", "EC2-11"]


def test_disabled_and_severity_override(session: AccountSession) -> None:
    cfg = ChecksConfig(disabled={"EC2-06"}, severity_overrides={"EC2-04": "High"})
    run = execute(checks(), [AccountTarget(session, ["us-east-1"])], client="c", config=cfg)
    ids = [o.entry.check_id for o in run.outcomes]
    assert "EC2-06" not in ids
    assert run.info.disabled_checks == ["EC2-06"]
    ec2 = next(o for o in run.outcomes if o.entry.check_id == "EC2-04")
    assert ec2.rating.severity == "High" and ec2.rating.source == "override"


def test_existing_run_dir_not_overwritten(session: AccountSession, tmp_path: Path) -> None:
    run = execute(checks()[:1], [AccountTarget(session, ["us-east-1"])], client="c")
    write_run(run, tmp_path, timestamp="t")
    try:
        write_run(run, tmp_path, timestamp="t")
    except FileExistsError:
        pass
    else:
        raise AssertionError("expected FileExistsError")


def test_manual_partial_check_without_findings(session: AccountSession) -> None:
    r = reg(Empty(), module_name="unverified_ami_in_use", automation="partial")
    run = execute([r], [AccountTarget(session, ["us-east-1"])], client="c")
    assert run.outcomes[0].status is Status.MANUAL_REVIEW
