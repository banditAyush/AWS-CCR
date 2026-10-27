"""GUARDDUTY-01 detector enablement."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.guardduty.checks.guardduty_not_enabled import GuardDutyNotEnabled
from awsccr.services.guardduty.collector import GuardDutyCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"


@pytest.fixture
def gd(aws: None) -> Any:
    return boto3.client("guardduty", region_name=REGION)


def test_enabled(session: AccountSession, gd: Any) -> None:
    det = gd.create_detector(Enable=True)["DetectorId"]
    result, status = run_check(GuardDutyNotEnabled(), session, REGION)
    assert status is Status.NOT_VULNERABLE
    assert result.resources[0].id == det and "ENABLED" in result.resources[0].reason


def test_disabled_detector(session: AccountSession, gd: Any) -> None:
    gd.create_detector(Enable=False)
    result, status = run_check(GuardDutyNotEnabled(), session, REGION)
    assert status is Status.VULNERABLE
    assert "DISABLED" in result.resources[0].reason
    assert any("external" in n for n in result.notes)


def test_no_detector(session: AccountSession, gd: Any) -> None:
    result, status = run_check(GuardDutyNotEnabled(), session, REGION)
    assert status is Status.VULNERABLE
    (res,) = result.resources
    assert res.name == "GuardDuty (us-east-1)" and "no detector" in res.reason


def test_denied(session: AccountSession, gd: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    deny(monkeypatch, GuardDutyCollector, "detector_ids", "guardduty")
    _, status = run_check(GuardDutyNotEnabled(), session, REGION)
    assert status is Status.ERROR


def test_detector_denied(session: AccountSession, gd: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    gd.create_detector(Enable=True)
    deny(monkeypatch, GuardDutyCollector, "detector", "guardduty")
    result, status = run_check(GuardDutyNotEnabled(), session, REGION)
    assert status is Status.ERROR and not result.resources
