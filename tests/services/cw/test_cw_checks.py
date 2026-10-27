"""CW-01..CW-04: alarms, CIS metric-filter alarms, event bus exposure."""

from __future__ import annotations

import json
from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.ct.collector import CloudTrailCollector
from awsccr.services.cw.checks.alarm_without_action_present import AlarmWithoutActionPresent
from awsccr.services.cw.checks.cloudwatch_event_bus_exposed import CloudwatchEventBusExposed
from awsccr.services.cw.checks.no_cloudtrail_config_changes_alarm_present import (
    NoCloudtrailConfigChangesAlarmPresent,
)
from awsccr.services.cw.checks.no_cloudtrail_config_changes_alarm_present import (
    matches as trail_matches,
)
from awsccr.services.cw.checks.no_sign_in_failures_alarm import NoSignInFailuresAlarm
from awsccr.services.cw.checks.no_sign_in_failures_alarm import matches as signin_matches
from awsccr.services.cw.collector import CwCollector
from awsccr.services.sns.collector import SnsCollector
from tests.helpers import by_id, deny, run_check

REGION = "us-east-1"
ACCOUNT = "123456789012"
FOREIGN = "1111" + "2222" + "3333"
TRAIL_PATTERN = (
    "{ ($.eventName = CreateTrail) || ($.eventName = UpdateTrail) || "
    "($.eventName = DeleteTrail) || ($.eventName = StartLogging) || "
    "($.eventName = StopLogging) }"
)
SIGNIN_PATTERN = '{ ($.eventName = ConsoleLogin) && ($.errorMessage = "Failed authentication") }'


@pytest.fixture
def cw(aws: None) -> Any:
    return boto3.client("cloudwatch", region_name=REGION)


def alarm(cw: Any, name: str, metric: str = "m", ns: str = "ns", **kw: Any) -> None:
    cw.put_metric_alarm(
        AlarmName=name,
        MetricName=metric,
        Namespace=ns,
        Statistic="Sum",
        Period=60,
        EvaluationPeriods=1,
        Threshold=1,
        ComparisonOperator="GreaterThanOrEqualToThreshold",
        **kw,
    )


# ---------------------------------------------------------------- CW-01


def test_alarm_without_action(session: AccountSession, cw: Any) -> None:
    topic = f"arn:aws:sns:{REGION}:{ACCOUNT}:t"
    alarm(cw, "good", AlarmActions=[topic])
    alarm(cw, "none")
    alarm(cw, "ok-only", OKActions=[topic])
    alarm(cw, "disabled", AlarmActions=[topic], ActionsEnabled=False)
    result, status = run_check(AlarmWithoutActionPresent(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.name: r for r in result.resources}
    assert res["good"].compliant
    assert not res["none"].compliant and not res["ok-only"].compliant
    assert not res["disabled"].compliant and "disabled" in res["disabled"].reason


def test_alarm_with_action_clean(session: AccountSession, cw: Any) -> None:
    alarm(cw, "good", AlarmActions=[f"arn:aws:sns:{REGION}:{ACCOUNT}:t"])
    _, status = run_check(AlarmWithoutActionPresent(), session, REGION)
    assert status is Status.NOT_VULNERABLE


# ---------------------------------------------------------------- CW-02 / CW-03


def test_patterns() -> None:
    assert trail_matches(TRAIL_PATTERN)
    assert trail_matches(TRAIL_PATTERN.replace("(", "").replace(")", ""))
    assert not trail_matches("{ ($.eventName = CreateTrail) || ($.eventName = UpdateTrail) }")
    assert not trail_matches(TRAIL_PATTERN.replace("= StopLogging", "!= StopLogging"))
    assert signin_matches(SIGNIN_PATTERN)
    assert not signin_matches("{ ($.eventName = ConsoleLogin) }")


def build(
    *,
    pattern: str | None,
    alarm_on: bool = True,
    subscribed: bool = True,
    logging: bool = True,
) -> None:
    """A multi-region trail to CloudWatch Logs, a metric filter, an alarm and a topic."""
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="trail-bucket")
    logs = boto3.client("logs", region_name=REGION)
    logs.create_log_group(logGroupName="trail-logs")
    group_arn = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:trail-logs:*"
    ct = boto3.client("cloudtrail", region_name=REGION)
    ct.create_trail(
        Name="main",
        S3BucketName="trail-bucket",
        IsMultiRegionTrail=True,
        IncludeGlobalServiceEvents=True,
        CloudWatchLogsLogGroupArn=group_arn,
        CloudWatchLogsRoleArn=f"arn:aws:iam::{ACCOUNT}:role/ct",
    )
    if logging:
        ct.start_logging(Name="main")
    if pattern is None:
        return
    logs.put_metric_filter(
        logGroupName="trail-logs",
        filterName="cis",
        filterPattern=pattern,
        metricTransformations=[
            {"metricName": "CisMetric", "metricNamespace": "CISBenchmark", "metricValue": "1"}
        ],
    )
    if not alarm_on:
        return
    sns = boto3.client("sns", region_name=REGION)
    topic = sns.create_topic(Name="alerts")["TopicArn"]
    if subscribed:
        sqs = boto3.client("sqs", region_name=REGION)
        url = sqs.create_queue(QueueName="q")["QueueUrl"]
        qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
            "QueueArn"
        ]
        sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=qarn)
    alarm(
        boto3.client("cloudwatch", region_name=REGION),
        "cis-alarm",
        metric="CisMetric",
        ns="CISBenchmark",
        AlarmActions=[topic],
    )


CASES = [
    (NoCloudtrailConfigChangesAlarmPresent, TRAIL_PATTERN),
    (NoSignInFailuresAlarm, SIGNIN_PATTERN),
]


@pytest.mark.parametrize(("check", "pattern"), CASES)
def test_cis_alarm_compliant(session: AccountSession, aws: None, check: type, pattern: str) -> None:
    build(pattern=pattern)
    result, status = run_check(check(), session, REGION)
    assert status is Status.NOT_VULNERABLE, result.resources[0].reason
    assert "cis-alarm" in result.resources[0].reason


@pytest.mark.parametrize(("check", "pattern"), CASES)
@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"pattern": None}, "No metric filter"),
        ({"pattern": "{ $.eventName = Other }"}, "No metric filter"),
        ({"alarm_on": False}, "no alarm"),
        ({"subscribed": False}, "confirmed subscription"),
        ({"logging": False}, "is logging"),
    ],
)
def test_cis_alarm_vulnerable(
    session: AccountSession,
    aws: None,
    check: type,
    pattern: str,
    kwargs: dict[str, Any],
    expected: str,
) -> None:
    build(**{"pattern": pattern, **kwargs})
    result, status = run_check(check(), session, REGION)
    assert status is Status.VULNERABLE
    assert expected in result.resources[0].reason


@pytest.mark.parametrize(("check", "pattern"), CASES)
def test_cis_alarm_no_trail_and_denied(
    session: AccountSession, aws: None, check: type, pattern: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    result, status = run_check(check(), session, REGION)
    assert status is Status.VULNERABLE
    assert "No trail" in result.resources[0].reason
    deny(monkeypatch, CloudTrailCollector, "trails", "cloudtrail")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR


@pytest.mark.parametrize(("check", "pattern"), CASES)
def test_cis_alarm_partial_failure_is_error(
    session: AccountSession, aws: None, check: type, pattern: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    build(pattern=pattern)
    deny(monkeypatch, SnsCollector, "subscriptions", "sns")
    result, status = run_check(check(), session, REGION)
    assert status is Status.ERROR and not result.resources


# ---------------------------------------------------------------- CW-04


def test_event_bus_exposed(session: AccountSession, aws: None) -> None:
    ev = boto3.client("events", region_name=REGION)
    ev.create_event_bus(Name="public")
    ev.put_permission(
        EventBusName="public", Action="events:PutEvents", Principal="*", StatementId="all"
    )
    ev.create_event_bus(Name="partner")
    ev.put_permission(
        EventBusName="partner", Action="events:PutEvents", Principal=FOREIGN, StatementId="p"
    )
    ev.create_event_bus(Name="org")
    ev.put_permission(
        EventBusName="org",
        Action="events:PutEvents",
        Principal="*",
        StatementId="org",
        Condition={"Type": "StringEquals", "Key": "aws:PrincipalOrgID", "Value": "o-abc"},
    )
    result, status = run_check(CloudwatchEventBusExposed(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.name: r for r in result.resources}
    assert not res["public"].compliant and "Principal *" in res["public"].reason
    assert not res["partner"].compliant and res["partner"].details["foreign_accounts"] == [FOREIGN]
    assert res["org"].compliant and res["default"].compliant


def test_event_bus_clean(session: AccountSession, aws: None) -> None:
    result, status = run_check(CloudwatchEventBusExposed(), session, REGION)
    assert status is Status.NOT_VULNERABLE
    assert [r.name for r in result.resources] == ["default"]


def test_event_bus_policy_unparseable(
    session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(CwCollector, "event_bus_policy", lambda self, name: "not json")
    result, status = run_check(CloudwatchEventBusExposed(), session, REGION)
    assert status is Status.VULNERABLE and "parsed" in result.resources[0].reason


def test_event_bus_policy_statement_shapes(
    session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    doc = {
        "Statement": [
            {"Sid": "any", "Effect": "Allow", "Principal": "*", "Action": "events:PutEvents"}
        ]
    }
    monkeypatch.setattr(CwCollector, "event_bus_policy", lambda self, name: json.dumps(doc))
    result, _ = run_check(CloudwatchEventBusExposed(), session, REGION)
    assert not by_id(result)[f"arn:aws:events:{REGION}:{ACCOUNT}:event-bus/default"].compliant


# ---------------------------------------------------------------- no resources / errors


@pytest.mark.parametrize(
    ("check", "method"),
    [
        (AlarmWithoutActionPresent, "alarms"),
        (CloudwatchEventBusExposed, "event_buses"),
    ],
)
def test_no_resources_and_denied(
    session: AccountSession,
    aws: None,
    check: type,
    method: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(CwCollector, method, lambda self: [])
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, CwCollector, method, "cloudwatch")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR


def test_bus_policy_denied_is_error(
    session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    deny(monkeypatch, CwCollector, "event_bus_policy", "events")
    result, status = run_check(CloudwatchEventBusExposed(), session, REGION)
    assert status is Status.ERROR and not result.resources
