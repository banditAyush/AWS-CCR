"""SECHUB-01 Security Hub disabled."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.sechub.checks.security_hub_disabled import SecurityHubDisabled
from awsccr.services.sechub.collector import SecurityHubCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"


@pytest.fixture
def sh(aws: None) -> Any:
    return boto3.client("securityhub", region_name=REGION)


def test_disabled(session: AccountSession, sh: Any) -> None:
    result, status = run_check(SecurityHubDisabled(), session, REGION)
    assert status is Status.VULNERABLE
    (res,) = result.resources
    assert not res.compliant and res.name == "Security Hub (us-east-1)"
    assert any("external service" in n for n in result.notes)


def test_enabled(session: AccountSession, sh: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    sh.enable_security_hub()
    # moto does not implement GetEnabledStandards.
    monkeypatch.setattr(
        SecurityHubCollector,
        "enabled_standards",
        lambda self: [{"StandardsArn": "arn:std", "StandardsStatus": "READY"}],
    )
    result, status = run_check(SecurityHubDisabled(), session, REGION)
    assert status is Status.NOT_VULNERABLE
    assert result.resources[0].arn.endswith(":hub/default")
    assert result.evidence["enabled_standards"] == [{"arn": "arn:std", "status": "READY"}]


def test_standards_unreadable_is_evidence_only(
    session: AccountSession, sh: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    sh.enable_security_hub()
    deny(monkeypatch, SecurityHubCollector, "enabled_standards", "securityhub")
    result, status = run_check(SecurityHubDisabled(), session, REGION)
    assert status is Status.NOT_VULNERABLE
    assert result.evidence["enabled_standards"]["unavailable"] == "AccessDenied"


def test_no_resources_not_applicable_never_happens(session: AccountSession, sh: Any) -> None:
    # The hub is always one resource per region: there is no "no resources" case.
    result, _ = run_check(SecurityHubDisabled(), session, REGION)
    assert len(result.resources) == 1


def test_denied(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    # Only "not subscribed" means disabled; AccessDenied on DescribeHub must be ERROR.
    deny(monkeypatch, SecurityHubCollector, "call", "securityhub")
    result, status = run_check(SecurityHubDisabled(), session, REGION)
    assert status is Status.ERROR and not result.resources
