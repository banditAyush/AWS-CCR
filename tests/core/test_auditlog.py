"""Command log and AWS call log (D-084)."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import boto3
import pytest
from botocore.stub import Stubber

from awsccr import cli
from awsccr.core import auditlog
from awsccr.core.aws_helpers import (
    CALL_LOG,
    AccessDenied,
    ReadOnlyViolation,
    call,
    call_account,
    paginate,
)
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.config import ChecksConfig
from awsccr.core.models import CheckResult
from awsccr.core.runner import AccountTarget, execute
from awsccr.core.session import AccountSession
from awsccr.privacy.mask import mask_run
from awsccr.reporting.output import write_run
from tests.core.test_runner_e2e import checks, reg


class Caller(Check):
    """Makes one real (moto) read-only call so the call log has an account-tagged entry."""

    id = "EC2-11"

    def run(self, ctx: CheckContext) -> CheckResult:
        call(ctx.session.client("ec2", ctx.region), "describe_vpcs")
        return ctx.result()


def lines(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text().splitlines()]


# ------------------------------------------------------------------ command log


def test_redact_argv() -> None:
    argv = [
        "scan", "--profile", "audit", "--external-id", "s3cr3t", "--mfa-serial=arn:x",
        "--aws-secret-access-key", "abc", "--regions", "all",
    ]  # fmt: skip
    assert auditlog.redact_argv(argv) == [
        "scan", "--profile", "audit", "--external-id", "***", "--mfa-serial=***",
        "--aws-secret-access-key", "***", "--regions", "all",
    ]  # fmt: skip


def test_cli_logs_to_output_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWSCCR_COMMAND_LOG", str(tmp_path))
    assert cli.main(["list"]) == 0
    (entry,) = lines(tmp_path / auditlog.LOG_NAME)
    assert entry["source"] == "cli"
    assert entry["command"] == ["awsccr", "list"]
    assert entry["exit_code"] == 0
    assert {"ts_start", "ts_end", "duration_s", "user", "host", "git_commit"} <= set(entry)


def test_cli_logs_to_engagement_runs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWSCCR_COMMAND_LOG", str(tmp_path / "default"))
    folder = tmp_path / "eng"
    assert cli.main(["engagement", "new", str(folder), "--client", "Acme"]) == 0
    assert cli.main(["mask", "--engagement", str(folder)]) == 2  # no runs yet
    entries = lines(folder / "runs" / auditlog.LOG_NAME)
    assert [e["exit_code"] for e in entries] == [0, 2]
    assert not (folder / "work" / auditlog.LOG_NAME).exists()  # agents can read work/
    assert not (tmp_path / "default" / auditlog.LOG_NAME).exists()


def test_write_failure_is_not_fatal(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("")
    auditlog.record(
        blocker / "sub" / auditlog.LOG_NAME, source="cli", command=["x"], started=0, exit_code=0
    )


# ------------------------------------------------------------------ AWS call log


def test_call_log_records_outcomes() -> None:
    client = boto3.client("ec2", region_name="eu-west-1")
    with Stubber(client) as stub, call_account("123456789012"):
        stub.add_response("describe_regions", {"Regions": []})
        stub.add_client_error("describe_vpcs", "UnauthorizedOperation")
        call(client, "describe_regions")
        with pytest.raises(AccessDenied):
            paginate(client, "describe_vpcs", "Vpcs")
        with pytest.raises(ReadOnlyViolation):
            call(client, "terminate_instances", InstanceIds=["i-1"])
    calls, dropped = CALL_LOG.take()
    assert dropped == 0
    assert [(c["operation"], c["outcome"]) for c in calls] == [
        ("DescribeRegions", "ok"),
        ("DescribeVpcs", "UnauthorizedOperation"),
        ("TerminateInstances", "refused"),
    ]
    assert all(c["account_id"] == "123456789012" and c["region"] == "eu-west-1" for c in calls)
    assert [c["read_only"] for c in calls] == [True, True, False]
    # Exact parameters are logged (D-095), also for a refused call; credentials never.
    assert calls[2]["params"] == {"InstanceIds": ["i-1"]}
    assert "Authorization" not in json.dumps(calls)
    assert CALL_LOG.take() == ([], 0)


def test_run_writes_api_call_log(session: AccountSession, tmp_path: Path) -> None:
    selected = [c for c in checks() if c.entry.check_id != "EC2-11"] + [reg(Caller())]
    run = execute(
        selected, [AccountTarget(session, ["us-east-1"])], client="Acme", config=ChecksConfig()
    )
    stats = run.summary_extras["api_calls"]
    assert stats["total"] == len(run.api_calls) > 0
    assert stats["mutating_calls_sent"] == 0 and stats["refused"] == 0
    assert {
        "operation": "DescribeVpcs",
        "account_id": "123456789012",
        "outcome": "ok",
    }.items() <= next(c for c in run.api_calls if c["operation"] == "DescribeVpcs").items()

    run_dir = write_run(run, tmp_path / "runs", timestamp="20260101T000000Z")
    assert len(json.loads((run_dir / "api_calls.json").read_text())["calls"]) == stats["total"]
    with (run_dir / "api_calls_summary.csv").open() as f:
        rows = list(csv.DictReader(f))
    assert sum(int(r["calls"]) for r in rows) == stats["total"]
    assert json.loads((run_dir / "summary.json").read_text())["api_calls"] == stats

    masked = mask_run(run_dir, tmp_path / "masked", tmp_path / "vault" / "map.json")
    assert not (masked.masked_dir / "api_calls.json").exists()
    assert not (masked.masked_dir / "api_calls_summary.csv").exists()
    assert masked.problems == []
