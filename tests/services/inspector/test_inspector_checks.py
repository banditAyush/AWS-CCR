"""INSPECTOR-01 enablement and INSPECTOR-02 exclusions (fixture data).

moto has no ListCoverage, and BatchGetAccountStatus needs a read-only
exception in the wrapper, so collector methods are patched.
"""

from __future__ import annotations

from typing import Any

import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.inspector.checks.aws_inspector_not_in_use import AwsInspectorNotInUse
from awsccr.services.inspector.checks.inspector_exclusions import InspectorExclusions
from awsccr.services.inspector.collector import InspectorCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
ACCOUNT = "123456789012"


def status(overall: str = "ENABLED", **scans: str) -> dict[str, Any]:
    states = {k: "ENABLED" for k in ("ec2", "ecr", "lambda")}
    states.update(scans)
    return {
        "accountId": ACCOUNT,
        "state": {"status": overall},
        "resourceState": {k: {"status": v} for k, v in states.items()},
    }


@pytest.fixture
def inspector(monkeypatch: pytest.MonkeyPatch, aws: None) -> Any:
    def install(
        account: dict[str, Any],
        coverage: list[dict[str, Any]] | None = None,
        filters: list[dict[str, Any]] | None = None,
    ) -> None:
        monkeypatch.setattr(InspectorCollector, "account_status", lambda self: account)
        monkeypatch.setattr(InspectorCollector, "inactive_coverage", lambda self: coverage or [])
        monkeypatch.setattr(InspectorCollector, "filters", lambda self: filters or [])

    return install


@pytest.mark.parametrize(
    ("account", "compliant", "text"),
    [
        (status(), True, "enabled for EC2"),
        (status("DISABLED"), False, "not enabled (status DISABLED)"),
        ({}, False, "not enabled"),
        (status(ecr="DISABLED", ec2="SUSPENDED"), False, "not scanning: EC2, ECR"),
    ],
)
def test_inspector_in_use(
    session: AccountSession, inspector: Any, account: dict[str, Any], compliant: bool, text: str
) -> None:
    inspector(account)
    result, st = run_check(AwsInspectorNotInUse(), session, REGION)
    assert st is (Status.NOT_VULNERABLE if compliant else Status.VULNERABLE)
    (res,) = result.resources
    assert res.compliant is compliant and text in res.reason
    assert res.name == "Amazon Inspector (us-east-1)"


def test_inspector_denied(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    deny(monkeypatch, InspectorCollector, "account_status", "inspector2")
    for check in (AwsInspectorNotInUse, InspectorExclusions):
        _, st = run_check(check(), session, REGION)
        assert st is Status.ERROR


def test_exclusions(session: AccountSession, inspector: Any) -> None:
    inspector(
        status(),
        coverage=[
            {
                "resourceId": "i-0abc",
                "resourceType": "AWS_EC2_INSTANCE",
                "accountId": ACCOUNT,
                "scanType": "PACKAGE",
                "scanStatus": {"statusCode": "INACTIVE", "reason": "EXCLUDED_BY_TAG"},
            },
            {
                "resourceId": "i-other",
                "resourceType": "AWS_EC2_INSTANCE",
                "accountId": "1111" + "2222" + "3333",
                "scanStatus": {"statusCode": "INACTIVE", "reason": "UNSUPPORTED_OS"},
            },
        ],
        filters=[
            {
                "arn": "arn:aws:inspector2:us-east-1:123456789012:owner/123456789012/filter/f1",
                "name": "hide-low",
                "action": "SUPPRESS",
                "criteria": {"severity": [{"comparison": "EQUALS", "value": "LOW"}]},
            },
            {"arn": "arn:x:filter/f2", "name": "noop", "action": "NONE", "criteria": {}},
        ],
    )
    result, st = run_check(InspectorExclusions(), session, REGION)
    assert st is Status.VULNERABLE
    res = {r.name: r for r in result.resources}
    assert set(res) == {"AWS_EC2_INSTANCE i-0abc", "hide-low"}
    assert "EXCLUDED_BY_TAG" in res["AWS_EC2_INSTANCE i-0abc"].reason
    assert "severity" in res["hide-low"].reason


def test_exclusions_clean(session: AccountSession, inspector: Any) -> None:
    inspector(status())
    result, st = run_check(InspectorExclusions(), session, REGION)
    assert st is Status.NOT_VULNERABLE and len(result.resources) == 1


def test_exclusions_not_enabled(session: AccountSession, inspector: Any) -> None:
    inspector(status("DISABLED"))
    _, st = run_check(InspectorExclusions(), session, REGION)
    assert st is Status.NOT_APPLICABLE


def test_exclusions_coverage_denied(
    session: AccountSession, inspector: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    inspector(status())
    deny(monkeypatch, InspectorCollector, "inactive_coverage", "inspector2")
    _, st = run_check(InspectorExclusions(), session, REGION)
    assert st is Status.ERROR


def test_filters_from_moto(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    """ListFilters through the real collector (moto)."""
    import boto3

    boto3.client("inspector2", region_name=REGION).create_filter(
        action="SUPPRESS",
        filterCriteria={"severity": [{"comparison": "EQUALS", "value": "LOW"}]},
        name="hide-low",
    )
    monkeypatch.setattr(InspectorCollector, "account_status", lambda self: status())
    monkeypatch.setattr(InspectorCollector, "inactive_coverage", lambda self: [])
    result, st = run_check(InspectorExclusions(), session, REGION)
    assert st is Status.VULNERABLE and result.resources[0].name == "hide-low"
