"""IAM-01, IAM-02, IAM-03."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.iam.checks.root_account_access_keys_present import (
    RootAccountAccessKeysPresent,
)
from awsccr.services.iam.checks.root_account_hardware_mfa_absent import (
    RootAccountHardwareMfaAbsent,
)
from awsccr.services.iam.checks.root_account_usage_within_last_90_days import (
    RootAccountUsageWithinLast90Days,
)
from awsccr.services.iam.collector import IamCollector
from tests.helpers import deny, run_check
from tests.services.iam.conftest import iso, row

ROOT = "<root_account>"
Report = Callable[[list[dict[str, str]]], None]


# ---------------------------------------------------------------- IAM-01


def test_root_usage_vulnerable(session: AccountSession, report: Report) -> None:
    report([row(ROOT, password_last_used=iso(10), mfa_active="true")])
    result, status = run_check(RootAccountUsageWithinLast90Days(), session, region=None)
    assert status is Status.VULNERABLE
    assert "password_last_used" in result.resources[0].reason
    assert result.resources[0].details["mfa_active"] is True


def test_root_usage_not_vulnerable(session: AccountSession, report: Report) -> None:
    report([row(ROOT, password_last_used=iso(200), access_key_1_last_used_date=iso(120))])
    _, status = run_check(RootAccountUsageWithinLast90Days(), session, region=None)
    assert status is Status.NOT_VULNERABLE


def test_root_usage_missing_root_row_is_error(session: AccountSession, report: Report) -> None:
    report([row("alice")])
    result, status = run_check(RootAccountUsageWithinLast90Days(), session, region=None)
    assert status is Status.ERROR
    assert result.errors[0].error_type == "MissingData"


def test_root_usage_access_denied(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    deny(monkeypatch, IamCollector, "credential_report", "iam")
    _, status = run_check(RootAccountUsageWithinLast90Days(), session, region=None)
    assert status is Status.ERROR


def test_root_usage_threshold_from_config(session: AccountSession, report: Report) -> None:
    from awsccr.core.config import ChecksConfig

    report([row(ROOT, password_last_used=iso(10))])
    cfg = ChecksConfig(thresholds={"root_usage_days": 5})
    _, status = run_check(RootAccountUsageWithinLast90Days(), session, region=None, config=cfg)
    assert status is Status.NOT_VULNERABLE


# ---------------------------------------------------------------- IAM-02


def summary(monkeypatch: pytest.MonkeyPatch, **values: int) -> None:
    monkeypatch.setattr(IamCollector, "account_summary", lambda self: dict(values))


def test_root_mfa_none(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    summary(monkeypatch, AccountMFAEnabled=0)
    result, status = run_check(RootAccountHardwareMfaAbsent(), session, region=None)
    assert status is Status.VULNERABLE
    assert result.resources[0].details["mfa_type"] == "none"


def test_root_mfa_virtual_is_vulnerable(
    session: AccountSession, iam: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    summary(monkeypatch, AccountMFAEnabled=1)
    monkeypatch.setattr(
        IamCollector,
        "virtual_mfa_devices",
        lambda self: [
            {
                "SerialNumber": "arn:aws:iam::123456789012:mfa/root-account-mfa-device",
                "User": {"Arn": "arn:aws:iam::123456789012:root"},
            }
        ],
    )
    result, status = run_check(RootAccountHardwareMfaAbsent(), session, region=None)
    assert status is Status.VULNERABLE
    assert result.resources[0].details["mfa_type"] == "virtual"


def test_root_mfa_hardware(
    session: AccountSession, iam: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    summary(monkeypatch, AccountMFAEnabled=1)
    _, status = run_check(RootAccountHardwareMfaAbsent(), session, region=None)
    assert status is Status.NOT_VULNERABLE


def test_root_mfa_always_one_resource(session: AccountSession, iam: Any) -> None:
    result, status = run_check(RootAccountHardwareMfaAbsent(), session, region=None)
    assert len(result.resources) == 1  # account-level: never NOT_APPLICABLE
    assert status is Status.VULNERABLE  # moto: no MFA


def test_root_mfa_access_denied(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    deny(monkeypatch, IamCollector, "account_summary", "iam")
    _, status = run_check(RootAccountHardwareMfaAbsent(), session, region=None)
    assert status is Status.ERROR


# ---------------------------------------------------------------- IAM-03


def test_root_keys_present(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch, report: Report
) -> None:
    summary(monkeypatch, AccountAccessKeysPresent=1)
    report([row(ROOT, access_key_1_active="true", access_key_1_last_used_date=iso(3))])
    result, status = run_check(RootAccountAccessKeysPresent(), session, region=None)
    assert status is Status.VULNERABLE
    assert result.resources[0].details["access_key_1_active"] == "true"


def test_root_keys_absent(session: AccountSession, iam: Any, report: Report) -> None:
    report([row(ROOT)])
    _, status = run_check(RootAccountAccessKeysPresent(), session, region=None)
    assert status is Status.NOT_VULNERABLE


def test_root_keys_report_unavailable_is_noted(
    session: AccountSession, iam: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    deny(monkeypatch, IamCollector, "credential_report", "iam")
    result, status = run_check(RootAccountAccessKeysPresent(), session, region=None)
    assert status is Status.NOT_VULNERABLE  # summary decides; report is evidence only
    assert result.evidence["root_access_key_usage"]["unavailable"] == "AccessDenied"
    assert "access_key_1_active" not in result.resources[0].details


def test_root_keys_access_denied(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    deny(monkeypatch, IamCollector, "account_summary", "iam")
    _, status = run_check(RootAccountAccessKeysPresent(), session, region=None)
    assert status is Status.ERROR
