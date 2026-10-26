"""IAM-04 Console User MFA Absent, IAM-09 unused credentials, and the report fetch."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.iam.checks.account_with_unused_credentials_enabled import (
    AccountWithUnusedCredentialsEnabled,
)
from awsccr.services.iam.checks.console_user_mfa_absent import ConsoleUserMfaAbsent
from awsccr.services.iam.collector import IamCollector
from tests.helpers import by_id, deny, run_check
from tests.services.iam.conftest import iso, row

Report = Callable[[list[dict[str, str]]], None]


def test_mfa_vulnerable(session: AccountSession, iam: Any, report: Report) -> None:
    iam.create_user(UserName="nomfa")
    iam.create_user(UserName="withmfa")
    report(
        [
            row("nomfa", console=True),
            row("withmfa", console=True, mfa_active="true"),
            row("apionly"),
        ]
    )
    result, status = run_check(ConsoleUserMfaAbsent(), session, region=None)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res["nomfa"].compliant and res["withmfa"].compliant
    assert "apionly" not in res
    assert res["nomfa"].details["mfa_devices_live"] == []


def test_mfa_stale_report_corrected_by_live_api(
    session: AccountSession, iam: Any, report: Report, monkeypatch: pytest.MonkeyPatch
) -> None:
    report([row("u", console=True)])
    monkeypatch.setattr(IamCollector, "mfa_devices", lambda self, n: [{"SerialNumber": "s"}])
    _, status = run_check(ConsoleUserMfaAbsent(), session, region=None)
    assert status is Status.NOT_VULNERABLE


def test_mfa_no_console_users(session: AccountSession, report: Report) -> None:
    report([row("<root_account>"), row("apionly")])
    _, status = run_check(ConsoleUserMfaAbsent(), session, region=None)
    assert status is Status.NOT_APPLICABLE


def test_mfa_access_denied(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    deny(monkeypatch, IamCollector, "credential_report", "iam")
    _, status = run_check(ConsoleUserMfaAbsent(), session, region=None)
    assert status is Status.ERROR


def test_mfa_live_check_denied_keeps_vulnerable(
    session: AccountSession, report: Report, monkeypatch: pytest.MonkeyPatch
) -> None:
    report([row("u", console=True)])
    deny(monkeypatch, IamCollector, "mfa_devices", "iam")
    result, status = run_check(ConsoleUserMfaAbsent(), session, region=None)
    assert status is Status.VULNERABLE and result.errors


def test_unused_credentials(session: AccountSession, report: Report) -> None:
    report(
        [
            row("stale", console=True, password_last_used=iso(200)),
            row("never", access_key_1_active="true"),
            row(
                "fresh",
                console=True,
                password_last_used=iso(1),
                access_key_2_active="true",
                access_key_2_last_used_date=iso(2),
            ),
            row("nocreds"),
        ]
    )
    result, status = run_check(AccountWithUnusedCredentialsEnabled(), session, region=None)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res["stale"].compliant and "password" in res["stale"].reason
    assert not res["never"].compliant and "never" in res["never"].reason
    assert res["fresh"].compliant and res["nocreds"].compliant


def test_unused_credentials_clean(session: AccountSession, report: Report) -> None:
    report([row("fresh", console=True, password_last_used=iso(1))])
    _, status = run_check(AccountWithUnusedCredentialsEnabled(), session, region=None)
    assert status is Status.NOT_VULNERABLE


def test_unused_credentials_no_users(session: AccountSession, report: Report) -> None:
    report([row("<root_account>")])
    _, status = run_check(AccountWithUnusedCredentialsEnabled(), session, region=None)
    assert status is Status.NOT_APPLICABLE


def test_unused_credentials_access_denied(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    deny(monkeypatch, IamCollector, "credential_report", "iam")
    _, status = run_check(AccountWithUnusedCredentialsEnabled(), session, region=None)
    assert status is Status.ERROR


def test_credential_report_fetch_with_moto(session: AccountSession, iam: Any) -> None:
    iam.create_user(UserName="alice")
    collector = IamCollector(session, "us-east-1")
    rows = collector.credential_report()
    assert [r["user"] for r in rows] == ["alice"]


def test_credential_report_polls_until_ready(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    collector = IamCollector(session, "us-east-1")
    calls: list[str] = []
    responses: list[Any] = [
        AwsCallError("iam", "GetCredentialReport", "ReportInProgress", "wait"),
        {"Content": b"user,arn\n<root_account>,arn:aws:iam::123456789012:root\n"},
    ]

    def fake_call(method: str, **kw: Any) -> Any:
        calls.append(method)
        if method == "generate_credential_report":
            return {"State": "STARTED"}
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(collector, "call", fake_call)
    monkeypatch.setattr(collector, "sleep", lambda s: None)
    assert collector.root_report_row() is not None
    assert calls == ["generate_credential_report", "get_credential_report", "get_credential_report"]


def test_unused_credentials_reason_gives_age_of_never_used(
    session: AccountSession, report: Report
) -> None:
    report(
        [
            row("new", console=True, user_creation_time=iso(3)),
            row("old", access_key_1_active="true", access_key_1_last_rotated=iso(400)),
        ]
    )
    result, status = run_check(AccountWithUnusedCredentialsEnabled(), session, region=None)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert "password (never used; created 3 days ago)" in res["new"].reason
    assert "access key 1 (never used; created 400 days ago)" in res["old"].reason
