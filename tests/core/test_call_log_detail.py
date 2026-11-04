"""Per-request API call log with exact parameters (D-095)."""

from __future__ import annotations

import contextlib
import csv
import io
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.awsrequest import AWSResponse

from awsccr.core.aws_helpers import (
    CALL_LOG,
    AwsCallError,
    ReadOnlyViolation,
    call,
    call_account,
    paginate,
)
from awsccr.privacy.mask import UNMASKED_FILES, mask_run
from awsccr.reporting import calllog
from awsccr.reporting.output import write_api_calls

ACCT = "123456789012"
ARN = f"arn:aws:iam::{ACCT}:user/ccr-readonly"
BUCKETS = ("prod-logs", "dev-assets", "backups-2026")


@pytest.fixture
def logged(aws: None) -> Iterator[None]:
    CALL_LOG.take()
    with call_account(ACCT, ARN):
        yield


def take() -> list[dict[str, Any]]:
    calls, dropped = CALL_LOG.take()
    assert dropped == 0
    return calls


def test_one_entry_per_bucket_with_exact_params(logged: None) -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    for b in BUCKETS:
        s3.create_bucket(Bucket=b)
    s3.put_bucket_policy(
        Bucket="prod-logs", Policy=json.dumps({"Version": "2012-10-17", "Statement": []})
    )
    CALL_LOG.take()
    for b in BUCKETS:
        with contextlib.suppress(AwsCallError):
            call(s3, "get_bucket_policy", Bucket=b)
    calls = calllog.enrich(take())
    assert [c["params"] for c in calls] == [{"Bucket": b} for b in BUCKETS]
    assert [c["resource"] for c in calls] == list(BUCKETS)
    assert [c["host"] for c in calls] == [f"{b}.s3.amazonaws.com" for b in BUCKETS]
    assert {(c["http_method"], c["path"]) for c in calls} == {("GET", "/?policy")}
    assert calls[0]["cli"] == "aws s3api get-bucket-policy --bucket prod-logs --region us-east-1"
    assert [(c["outcome"], c["http_status"]) for c in calls] == [
        ("ok", 200), ("NoSuchBucketPolicy", 404), ("NoSuchBucketPolicy", 404),
    ]  # fmt: skip
    assert calls[1]["error_code"] == "NoSuchBucketPolicy"
    for c in calls:
        assert c["account_id"] == ACCT and c["principal_arn"] == ARN
        assert c["event_source"] == "s3.amazonaws.com" and c["request_id"]
        assert "awsccr" in c["user_agent"] or "Botocore" in c["user_agent"]
    assert len({c["call_id"] for c in calls}) == 3 and [c["seq"] for c in calls] == [1, 2, 3]


def test_each_page_is_its_own_entry_with_the_raw_token(logged: None) -> None:
    iam = boto3.client("iam")
    for i in range(5):
        iam.create_role(RoleName=f"role-{i}", AssumeRolePolicyDocument="{}")
    CALL_LOG.take()
    roles = paginate(iam, "list_roles", "Roles", PaginationConfig={"PageSize": 2})
    assert len(roles) == 5
    calls = calllog.enrich(take())
    assert [c["page"] for c in calls] == [1, 2, 3]
    assert len({c["call_id"] for c in calls}) == 1
    assert "Marker" not in calls[0]["params"]
    token = calls[1]["params"]["Marker"]
    assert token and token != "<continuation-token>"  # exact, never masked
    assert calls[1]["cli"].endswith(f"--starting-token {token}")
    assert all(c["pages"] == 1 for c in calls)


def test_retry_attempts_are_logged_separately(logged: None) -> None:
    ec2 = boto3.client("ec2", region_name="ap-south-1")
    sent = {"n": 0}

    class Raw:
        def stream(self, **_: Any) -> Iterator[bytes]:
            yield b""

    def flaky(request: Any, **_: Any) -> AWSResponse | None:
        sent["n"] += 1
        return AWSResponse(request.url, 503, {}, Raw()) if sent["n"] == 1 else None

    ec2.meta.events.register_first("before-send", flaky)
    filters = [{"Name": "instance-state-name", "Values": ["running"]}]
    call(ec2, "describe_instances", Filters=filters)
    calls = take()
    assert [(c["attempt"], c["outcome"], c["http_status"]) for c in calls] == [
        (1, "retried", 503),
        (2, "ok", 200),
    ]
    assert all(c["params"] == {"Filters": filters} for c in calls)
    assert calls[0]["call_id"] == calls[1]["call_id"] and calls[0]["pages"] == 0


def test_refused_call_keeps_its_params(logged: None) -> None:
    with pytest.raises(ReadOnlyViolation):
        call(
            boto3.client("ec2", region_name="us-east-1"), "terminate_instances", InstanceIds=["i-1"]
        )
    [c] = calllog.enrich(take())
    assert c["outcome"] == "refused" and c["params"] == {"InstanceIds": ["i-1"]}
    assert (
        c["host"] == ""
        and c["cli"] == "aws ec2 terminate-instances --instance-ids i-1 --region us-east-1"
    )


def test_written_files_have_no_credentials_and_stay_out_of_masked(
    logged: None, tmp_path: Path
) -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="prod-logs")
    call(s3, "list_buckets")
    run = tmp_path / "runs" / "Acme" / "20261103T105540Z"
    run.mkdir(parents=True)
    write_api_calls(run, take())
    for name in ("api_calls.json", "api_calls.csv"):
        text = (run / name).read_text()
        for secret in ("Authorization", "X-Amz-Security-Token", "Signature=", "AWS4-HMAC-SHA256"):
            assert secret not in text, (name, secret)
    rows = list(csv.DictReader(io.StringIO((run / "api_calls.csv").read_text())))
    assert list(rows[-1]) == calllog.CSV_COLUMNS
    assert (
        rows[-1]["operation"] == "ListBuckets"
        and rows[-1]["cli"] == "aws s3api list-buckets --region us-east-1"
    )

    (run / "summary.json").write_text(json.dumps({"run": {}, "checks": []}))
    result = mask_run(run, tmp_path / "masked", tmp_path / "vault" / "map.json")
    assert {"api_calls.json", "api_calls.csv"} <= UNMASKED_FILES
    assert not any(p.name.startswith("api_calls") for p in result.masked_dir.rglob("*"))


def test_cli_renders_flags_lists_and_json() -> None:
    entry = {
        "service": "ec2", "operation": "DescribeSecurityGroups", "region": "eu-west-1",
        "params": {"GroupIds": ["sg-1", "sg-2"], "DryRun": False,
                   "Filters": [{"Name": "vpc-id", "Values": ["vpc-1"]}]},
    }  # fmt: skip
    assert calllog.cli_command(entry) == (
        "aws ec2 describe-security-groups --group-ids sg-1 sg-2 --no-dry-run "
        """--filters '[{"Name":"vpc-id","Values":["vpc-1"]}]' --region eu-west-1"""
    )
    assert calllog.resource_of(entry["params"]) == "sg-1 sg-2"  # type: ignore[arg-type]
    iam = {
        "service": "iam",
        "operation": "GetRole",
        "region": "aws-global",
        "params": {"RoleName": "admin"},
    }
    assert calllog.cli_command(iam) == "aws iam get-role --role-name admin"


def test_setup_calls_get_the_single_targets_owner(aws: None) -> None:
    from awsccr.core.config import ChecksConfig
    from awsccr.core.runner import AccountTarget, execute
    from awsccr.core.session import AccountSession

    session = AccountSession(boto3.Session(region_name="us-east-1"), name="t")
    CALL_LOG.take()
    session.enabled_regions()  # a setup call outside any task
    run = execute([], [AccountTarget(session, ["us-east-1"])], client="Acme", config=ChecksConfig())
    assert run.api_calls and all(c["account_id"] == ACCT for c in run.api_calls)
    assert all(c["principal_arn"].startswith("arn:aws:") for c in run.api_calls)
