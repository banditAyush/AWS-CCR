"""IAM-07 password policy, IAM-11 Access Analyzer, IAM-17 CloudTrail logging."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.ct.collector import CloudTrailCollector
from awsccr.services.iam.checks.cloudtrail_logging_is_disabled import CloudtrailLoggingIsDisabled
from awsccr.services.iam.checks.iam_access_analyzer_disabled import IamAccessAnalyzerDisabled
from awsccr.services.iam.checks.weak_password_policy_configured import (
    WeakPasswordPolicyConfigured,
)
from awsccr.services.iam.collector import AccessAnalyzerCollector, IamCollector
from awsccr.shared.cloudtrail import records_management_events
from tests.helpers import deny, run_check

STRONG = dict(
    MinimumPasswordLength=14,
    RequireSymbols=True,
    RequireNumbers=True,
    RequireUppercaseCharacters=True,
    RequireLowercaseCharacters=True,
    MaxPasswordAge=90,
)

# ---------------------------------------------------------------- IAM-07


def test_no_password_policy(session: AccountSession, iam: Any) -> None:
    result, status = run_check(WeakPasswordPolicyConfigured(), session, region=None)
    assert status is Status.VULNERABLE
    assert "no account password policy" in result.resources[0].reason


def test_weak_password_policy(session: AccountSession, iam: Any) -> None:
    iam.update_account_password_policy(
        **{**STRONG, "MinimumPasswordLength": 8, "RequireSymbols": False}
    )
    result, status = run_check(WeakPasswordPolicyConfigured(), session, region=None)
    assert status is Status.VULNERABLE
    weak = result.resources[0].details["weaknesses"]
    assert any("minimum length 8" in w for w in weak) and any("RequireSymbols" in w for w in weak)


def test_strong_password_policy(session: AccountSession, iam: Any) -> None:
    iam.update_account_password_policy(**STRONG)
    _, status = run_check(WeakPasswordPolicyConfigured(), session, region=None)
    assert status is Status.NOT_VULNERABLE


def test_password_policy_denied(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    deny(monkeypatch, IamCollector, "password_policy", "iam")
    _, status = run_check(WeakPasswordPolicyConfigured(), session, region=None)
    assert status is Status.ERROR


# ---------------------------------------------------------------- IAM-11


def analyzers(monkeypatch: pytest.MonkeyPatch, items: list[dict[str, Any]]) -> None:
    # moto does not implement ListAnalyzers.
    monkeypatch.setattr(AccessAnalyzerCollector, "analyzers", lambda self: items)


def test_analyzer_missing(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    analyzers(monkeypatch, [])
    result, status = run_check(IamAccessAnalyzerDisabled(), session, region="eu-west-1")
    assert status is Status.VULNERABLE
    assert result.resources[0].region == "eu-west-1"


def test_analyzer_unused_access_only_is_vulnerable(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    analyzers(monkeypatch, [{"name": "u", "type": "ACCOUNT_UNUSED_ACCESS", "status": "ACTIVE"}])
    _, status = run_check(IamAccessAnalyzerDisabled(), session)
    assert status is Status.VULNERABLE


def test_analyzer_active(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    analyzers(monkeypatch, [{"name": "a", "type": "ACCOUNT", "status": "ACTIVE", "arn": "x"}])
    _, status = run_check(IamAccessAnalyzerDisabled(), session)
    assert status is Status.NOT_VULNERABLE


def test_analyzer_denied(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    deny(monkeypatch, AccessAnalyzerCollector, "analyzers", "accessanalyzer")
    _, status = run_check(IamAccessAnalyzerDisabled(), session)
    assert status is Status.ERROR


def test_analyzer_collector_uses_list_analyzers(session: AccountSession) -> None:
    from botocore.stub import Stubber

    collector = AccessAnalyzerCollector(session, "us-east-1")
    client = collector.client()
    with Stubber(client) as stub:
        stub.add_response("list_analyzers", {"analyzers": []})
        assert collector.analyzers() == []


# ---------------------------------------------------------------- IAM-17


@pytest.fixture
def cloudtrail(aws: None) -> Any:
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="trail-bucket")
    return boto3.client("cloudtrail", region_name="us-east-1")


def test_no_trails_vulnerable(session: AccountSession, cloudtrail: Any) -> None:
    result, status = run_check(CloudtrailLoggingIsDisabled(), session)
    assert status is Status.VULNERABLE
    assert result.resources[0].resource_type == "cloudtrail-region-coverage"


def test_trail_not_logging(session: AccountSession, cloudtrail: Any) -> None:
    cloudtrail.create_trail(Name="main-trail", S3BucketName="trail-bucket", IsMultiRegionTrail=True)
    result, status = run_check(CloudtrailLoggingIsDisabled(), session)
    assert status is Status.VULNERABLE
    trail = next(r for r in result.resources if r.resource_type == "cloudtrail-trail")
    assert "logging is stopped" in trail.reason


def test_trail_logging(session: AccountSession, cloudtrail: Any) -> None:
    cloudtrail.create_trail(Name="main-trail", S3BucketName="trail-bucket", IsMultiRegionTrail=True)
    cloudtrail.start_logging(Name="main-trail")
    _, status = run_check(CloudtrailLoggingIsDisabled(), session)
    assert status is Status.NOT_VULNERABLE


def test_multi_region_trail_covers_other_region(session: AccountSession, cloudtrail: Any) -> None:
    cloudtrail.create_trail(Name="main-trail", S3BucketName="trail-bucket", IsMultiRegionTrail=True)
    cloudtrail.start_logging(Name="main-trail")
    result, status = run_check(CloudtrailLoggingIsDisabled(), session, region="eu-west-1")
    assert status is Status.NOT_VULNERABLE
    assert [r.resource_type for r in result.resources] == ["cloudtrail-region-coverage"]


def test_trail_status_denied(
    session: AccountSession, cloudtrail: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    cloudtrail.create_trail(Name="main-trail", S3BucketName="trail-bucket")
    deny(monkeypatch, CloudTrailCollector, "trail_status", "cloudtrail")
    result, status = run_check(CloudtrailLoggingIsDisabled(), session)
    # Coverage cannot be confirmed: the region is reported uncovered and the error is kept.
    assert status is Status.VULNERABLE
    assert result.errors[0].error_type == "AccessDenied"


def test_describe_trails_denied(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    deny(monkeypatch, CloudTrailCollector, "trails", "cloudtrail")
    _, status = run_check(CloudtrailLoggingIsDisabled(), session)
    assert status is Status.ERROR


def test_management_event_selectors() -> None:
    assert records_management_events({"EventSelectors": [{"IncludeManagementEvents": True}]})
    assert not records_management_events({"EventSelectors": [{"IncludeManagementEvents": False}]})
    adv = {
        "AdvancedEventSelectors": [
            {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}]}
        ]
    }
    assert records_management_events(adv)
    data_only = {
        "AdvancedEventSelectors": [
            {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]}]}
        ]
    }
    assert not records_management_events(data_only)
