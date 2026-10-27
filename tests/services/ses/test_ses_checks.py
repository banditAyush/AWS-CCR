"""SES-01 DKIM, SES-02 exposed identities and SES-03 unverified identities."""

from __future__ import annotations

import json
from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.ses.checks.dkim_disabled import DkimDisabled
from awsccr.services.ses.checks.exposed_ses_identities import ExposedSesIdentities
from awsccr.services.ses.checks.ses_identity_unverified import SesIdentityUnverified
from awsccr.services.ses.collector import SesCollector
from tests.helpers import by_id, deny, run_check

REGION = "us-east-1"
FOREIGN = "1111" + "2222" + "3333"


@pytest.fixture
def ses(aws: None) -> Any:
    return boto3.client("sesv2", region_name=REGION)


@pytest.fixture
def fixture_identities(monkeypatch: pytest.MonkeyPatch, aws: None) -> Any:
    """moto always reports DKIM off and verification SUCCESS; stub GetEmailIdentity."""

    def install(data: dict[str, dict[str, Any]]) -> None:
        monkeypatch.setattr(
            SesCollector,
            "identities",
            lambda self: [{"IdentityName": n, "IdentityType": "DOMAIN"} for n in data],
        )
        monkeypatch.setattr(SesCollector, "identity", lambda self, n: data[n])

    return install


def ident(signing: bool, dkim: str, verification: str) -> dict[str, Any]:
    return {
        "IdentityType": "DOMAIN",
        "DkimAttributes": {"SigningEnabled": signing, "Status": dkim},
        "VerificationStatus": verification,
        "VerifiedForSendingStatus": verification == "SUCCESS",
        "Policies": {},
    }


def test_dkim(session: AccountSession, fixture_identities: Any) -> None:
    fixture_identities(
        {
            "good.example": ident(True, "SUCCESS", "SUCCESS"),
            "off.example": ident(False, "NOT_STARTED", "SUCCESS"),
            "pending.example": ident(True, "PENDING", "SUCCESS"),
        }
    )
    result, status = run_check(DkimDisabled(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert res["good.example"].compliant
    assert not res["off.example"].compliant and "disabled" in res["off.example"].reason
    assert not res["pending.example"].compliant and "PENDING" in res["pending.example"].reason


def test_dkim_clean(session: AccountSession, fixture_identities: Any) -> None:
    fixture_identities({"good.example": ident(True, "SUCCESS", "SUCCESS")})
    _, status = run_check(DkimDisabled(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_dkim_moto_identity_is_vulnerable(session: AccountSession, ses: Any) -> None:
    ses.create_email_identity(EmailIdentity="example.com")
    result, status = run_check(DkimDisabled(), session, REGION)
    assert status is Status.VULNERABLE and result.resources[0].name == "example.com"


def test_unverified(session: AccountSession, fixture_identities: Any) -> None:
    fixture_identities(
        {
            "good.example": ident(True, "SUCCESS", "SUCCESS"),
            "failed.example": ident(True, "SUCCESS", "FAILED"),
        }
    )
    result, status = run_check(SesIdentityUnverified(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert res["good.example"].compliant and not res["failed.example"].compliant


def test_unverified_clean(session: AccountSession, ses: Any) -> None:
    ses.create_email_identity(EmailIdentity="example.com")
    _, status = run_check(SesIdentityUnverified(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def policy(principal: Any) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "Send",
                    "Effect": "Allow",
                    "Principal": principal,
                    "Action": "ses:SendEmail",
                    "Resource": "*",
                }
            ],
        }
    )


def test_exposed(session: AccountSession, ses: Any) -> None:
    for name in ("public.example", "shared.example", "own.example", "none.example"):
        ses.create_email_identity(EmailIdentity=name)
    ses.create_email_identity_policy(
        EmailIdentity="public.example", PolicyName="p", Policy=policy("*")
    )
    ses.create_email_identity_policy(
        EmailIdentity="shared.example",
        PolicyName="p",
        Policy=policy({"AWS": f"arn:aws:iam::{FOREIGN}:root"}),
    )
    ses.create_email_identity_policy(
        EmailIdentity="own.example",
        PolicyName="p",
        Policy=policy({"AWS": "arn:aws:iam::123456789012:root"}),
    )
    result, status = run_check(ExposedSesIdentities(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res["public.example"].compliant and "p/Send" in res["public.example"].reason
    assert res["shared.example"].details["foreign_accounts"] == [FOREIGN]
    assert res["own.example"].compliant and res["none.example"].compliant


def test_exposed_clean(session: AccountSession, ses: Any) -> None:
    ses.create_email_identity(EmailIdentity="none.example")
    _, status = run_check(ExposedSesIdentities(), session, REGION)
    assert status is Status.NOT_VULNERABLE


@pytest.mark.parametrize("check", [DkimDisabled, ExposedSesIdentities, SesIdentityUnverified])
def test_no_identities_and_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, SesCollector, "identities", "sesv2")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR


def test_identity_denied(
    session: AccountSession, ses: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    ses.create_email_identity(EmailIdentity="example.com")
    deny(monkeypatch, SesCollector, "identity", "sesv2")
    result, status = run_check(DkimDisabled(), session, REGION)
    assert status is Status.ERROR and not result.resources
