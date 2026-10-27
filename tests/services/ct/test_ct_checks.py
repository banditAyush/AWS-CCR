"""CloudTrail checks CT-01..CT-10 against moto."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.ct.checks.cloudtrail_bucket_mfa_delete_disabled import (
    CloudtrailBucketMfaDeleteDisabled as BucketMfa,
)
from awsccr.services.ct.checks.cloudtrail_bucket_publicly_accessible import (
    CloudtrailBucketPubliclyAccessible as BucketPublic,
)
from awsccr.services.ct.checks.cloudtrail_logs_encryption import CloudtrailLogsEncryption as Kms
from awsccr.services.ct.checks.data_events_logging_disabled import (
    DataEventsLoggingDisabled as DataEvents,
)
from awsccr.services.ct.checks.global_services_logging_disabled import (
    GlobalServicesLoggingDisabled as GlobalOff,
)
from awsccr.services.ct.checks.global_services_logging_duplicated import (
    GlobalServicesLoggingDuplicated as GlobalDup,
)
from awsccr.services.ct.checks.log_file_validation_disabled import (
    LogFileValidationDisabled as Validation,
)
from awsccr.services.ct.checks.management_event_logging_disabled import (
    ManagementEventLoggingDisabled as MgmtEvents,
)
from awsccr.services.ct.checks.trail_disabled import TrailDisabled
from awsccr.services.ct.checks.trail_not_integrated_with_cloudwatch import (
    TrailNotIntegratedWithCloudwatch as CloudWatch,
)
from awsccr.services.ct.collector import CloudTrailCollector
from awsccr.services.s3.collector import S3Collector
from tests.helpers import deny, run_check

REGION = "us-east-1"
PER_TRAIL = [Validation, CloudWatch, BucketMfa, Kms, DataEvents, BucketPublic, MgmtEvents]
ALL_CHECKS = [*PER_TRAIL, GlobalOff, GlobalDup, TrailDisabled]


@pytest.fixture
def ct(aws: None) -> Any:
    return boto3.client("cloudtrail", region_name=REGION)


@pytest.fixture
def s3(aws: None) -> Any:
    return boto3.client("s3", region_name=REGION)


def trail(ct: Any, s3: Any, name: str, logging: bool = True, **kw: Any) -> str:
    bucket = f"{name}-logs"
    s3.create_bucket(Bucket=bucket)
    arn: str = ct.create_trail(Name=name, S3BucketName=bucket, **kw)["TrailARN"]
    if logging:
        ct.start_logging(Name=name)
    return arn


def by_name(result: Any) -> dict[str, Any]:
    return {r.name: r for r in result.resources}


def run(check: type, session: AccountSession) -> tuple[Any, Status]:
    region = REGION if check is TrailDisabled else None
    return run_check(check(), session, region)


def test_log_file_validation(session: AccountSession, ct: Any, s3: Any) -> None:
    trail(ct, s3, "validated", EnableLogFileValidation=True)
    trail(ct, s3, "plain")
    result, status = run(Validation, session)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["validated"].compliant and not res["plain"].compliant
    assert res["plain"].region == REGION


def test_log_file_validation_clean(session: AccountSession, ct: Any, s3: Any) -> None:
    trail(ct, s3, "validated", EnableLogFileValidation=True)
    _, status = run(Validation, session)
    assert status is Status.NOT_VULNERABLE


def test_cloudwatch_integration(session: AccountSession, ct: Any, s3: Any) -> None:
    logs = boto3.client("logs", region_name=REGION)
    logs.create_log_group(logGroupName="trail")
    group = logs.describe_log_groups()["logGroups"][0]["arn"]
    trail(
        ct,
        s3,
        "wired",
        CloudWatchLogsLogGroupArn=group,
        CloudWatchLogsRoleArn="arn:aws:iam::123456789012:role/ct",
    )
    trail(ct, s3, "unwired")
    result, status = run(CloudWatch, session)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["wired"].compliant and not res["unwired"].compliant


def test_kms(session: AccountSession, ct: Any, s3: Any) -> None:
    key = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    trail(ct, s3, "keyed", KmsKeyId=key)
    trail(ct, s3, "sse-s3")
    result, status = run(Kms, session)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["keyed"].compliant
    assert res["sse-s3"].details["rating_condition"] == "Encryption present, not using CMK"


def test_kms_clean(session: AccountSession, ct: Any, s3: Any) -> None:
    key = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    trail(ct, s3, "keyed", KmsKeyId=key)
    _, status = run(Kms, session)
    assert status is Status.NOT_VULNERABLE


def test_data_and_management_events(session: AccountSession, ct: Any, s3: Any) -> None:
    trail(ct, s3, "data")
    ct.put_event_selectors(
        TrailName="data",
        EventSelectors=[
            {
                "ReadWriteType": "All",
                "IncludeManagementEvents": False,
                "DataResources": [{"Type": "AWS::S3::Object", "Values": ["arn:aws:s3"]}],
            }
        ],
    )
    trail(ct, s3, "mgmt")
    ct.put_event_selectors(
        TrailName="mgmt",
        EventSelectors=[{"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True}],
    )
    data, data_status = run(DataEvents, session)
    mgmt, mgmt_status = run(MgmtEvents, session)
    assert data_status is Status.VULNERABLE and mgmt_status is Status.VULNERABLE
    d, m = by_name(data), by_name(mgmt)
    assert d["data"].compliant and not d["mgmt"].compliant
    assert not m["data"].compliant and m["mgmt"].compliant
    assert m["mgmt"].details["read_write_type"] == ["WriteOnly"]


def test_advanced_selectors_count_as_data_events(
    session: AccountSession, ct: Any, s3: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    trail(ct, s3, "adv")
    monkeypatch.setattr(
        CloudTrailCollector,
        "event_selectors",
        lambda self, t: {
            "AdvancedEventSelectors": [
                {
                    "FieldSelectors": [
                        {"Field": "eventCategory", "Equals": ["Data"]},
                        {"Field": "resources.type", "Equals": ["AWS::Lambda::Function"]},
                    ]
                }
            ]
        },
    )
    result, status = run(DataEvents, session)
    assert status is Status.NOT_VULNERABLE
    assert by_name(result)["adv"].details["data_event_resource_types"] == ["AWS::Lambda::Function"]


def test_global_services(session: AccountSession, ct: Any, s3: Any) -> None:
    _, status = run(GlobalOff, session)
    assert status is Status.VULNERABLE  # no trails at all
    trail(ct, s3, "regional-only", IncludeGlobalServiceEvents=False)
    _, status = run(GlobalOff, session)
    assert status is Status.VULNERABLE
    trail(ct, s3, "global")
    result, status = run(GlobalOff, session)
    assert status is Status.NOT_VULNERABLE
    assert result.resources[0].details["effective_trails"] == ["global"]


def test_global_services_stopped_trail(session: AccountSession, ct: Any, s3: Any) -> None:
    trail(ct, s3, "stopped", logging=False)
    _, status = run(GlobalOff, session)
    assert status is Status.VULNERABLE


def test_global_duplicated(session: AccountSession, ct: Any, s3: Any) -> None:
    trail(ct, s3, "one")
    _, status = run(GlobalDup, session)
    assert status is Status.NOT_VULNERABLE
    trail(ct, s3, "two")
    result, status = run(GlobalDup, session)
    assert status is Status.VULNERABLE
    assert "one" in result.resources[0].reason and "two" in result.resources[0].reason


def test_trail_disabled(session: AccountSession, ct: Any, s3: Any) -> None:
    trail(ct, s3, "stopped", logging=False)
    _, status = run(TrailDisabled, session)
    assert status is Status.VULNERABLE
    trail(ct, s3, "running")
    result, status = run(TrailDisabled, session)
    assert status is Status.VULNERABLE  # the region is covered, but "stopped" is still listed
    res = by_name(result)
    assert res[f"CloudTrail coverage ({REGION})"].compliant
    assert not res["stopped"].compliant and res["running"].compliant


def test_trail_disabled_clean(session: AccountSession, ct: Any, s3: Any) -> None:
    trail(ct, s3, "running")
    _, status = run(TrailDisabled, session)
    assert status is Status.NOT_VULNERABLE


def test_bucket_mfa_delete(
    session: AccountSession, ct: Any, s3: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    trail(ct, s3, "guarded")
    trail(ct, s3, "open")
    states = {"guarded-logs": {"Status": "Enabled", "MFADelete": "Enabled"}, "open-logs": {}}
    monkeypatch.setattr(S3Collector, "versioning", lambda self, b: states[b["Name"]])
    result, status = run(BucketMfa, session)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["guarded"].compliant and not res["open"].compliant
    assert "open-logs" in res["open"].reason


def test_bucket_public_and_logging(session: AccountSession, ct: Any, s3: Any) -> None:
    block = {
        k: True
        for k in (
            "BlockPublicAcls",
            "IgnorePublicAcls",
            "BlockPublicPolicy",
            "RestrictPublicBuckets",
        )
    }
    trail(ct, s3, "tidy")
    s3.put_public_access_block(Bucket="tidy-logs", PublicAccessBlockConfiguration=block)
    s3.create_bucket(Bucket="access-logs", ACL="log-delivery-write")
    s3.put_bucket_logging(
        Bucket="tidy-logs",
        BucketLoggingStatus={
            "LoggingEnabled": {"TargetBucket": "access-logs", "TargetPrefix": "t/"}
        },
    )
    trail(ct, s3, "sloppy")
    result, status = run(BucketPublic, session)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["tidy"].compliant
    assert not res["sloppy"].compliant
    assert "Block Public Access" in res["sloppy"].reason
    assert "access logging is disabled" in res["sloppy"].reason


def test_bucket_in_other_account_is_error(
    session: AccountSession, ct: Any, s3: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    trail(ct, s3, "central")
    monkeypatch.setattr(S3Collector, "buckets", lambda self: [])
    result, status = run(BucketMfa, session)
    assert status is Status.ERROR and not result.resources
    assert "not in this account" in result.errors[0].message


@pytest.mark.parametrize("check", PER_TRAIL)
def test_no_trails(session: AccountSession, check: type) -> None:
    _, status = run(check, session)
    assert status is Status.NOT_APPLICABLE


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_access_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    deny(monkeypatch, CloudTrailCollector, "all_trails", "cloudtrail")
    deny(monkeypatch, CloudTrailCollector, "trails", "cloudtrail")
    _, status = run(check, session)
    assert status is Status.ERROR
