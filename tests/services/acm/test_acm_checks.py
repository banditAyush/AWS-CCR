"""ACM-01 expired certificates, ACM-02 transparency logging, ACM-03 renewal window."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
import pytest

from awsccr.core import clock
from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.acm.checks.aws_acm_certificates_renewal_30_days_before_expiration import (
    AwsAcmCertificatesRenewal30DaysBeforeExpiration,
)
from awsccr.services.acm.checks.expired_certificate_present import ExpiredCertificatePresent
from awsccr.services.acm.checks.transparency_logging_disabled import TransparencyLoggingDisabled
from awsccr.services.acm.collector import AcmCollector
from tests.helpers import by_id, deny, run_check

REGION = "us-east-1"


@pytest.fixture
def acm(aws: None) -> Any:
    return boto3.client("acm", region_name=REGION)


def request(acm: Any, domain: str, **kw: Any) -> str:
    arn: str = acm.request_certificate(DomainName=domain, **kw)["CertificateArn"]
    return arn


def fake(arn: str, **kw: Any) -> dict[str, Any]:
    return {"CertificateArn": arn, "DomainName": "x.example.com", "Type": "AMAZON_ISSUED", **kw}


def test_expired(session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime.now(UTC)
    certs = [
        fake("arn:c/old", NotAfter=now - timedelta(days=3), Status="ISSUED", InUseBy=["lb"]),
        fake("arn:c/status", Status="EXPIRED"),
        fake("arn:c/ok", NotAfter=now + timedelta(days=30), Status="ISSUED"),
    ]
    monkeypatch.setattr(AcmCollector, "certificates", lambda self: certs)
    result, status = run_check(ExpiredCertificatePresent(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res["arn:c/old"].compliant and "3 day" in res["arn:c/old"].reason
    assert "In use" in res["arn:c/old"].reason
    assert not res["arn:c/status"].compliant
    assert res["arn:c/ok"].compliant
    assert res["arn:c/ok"].name == "x.example.com (ok)"


def test_expired_by_clock(
    session: AccountSession, acm: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    arn = request(acm, "a.example.com")
    _, status = run_check(ExpiredCertificatePresent(), session, REGION)
    assert status is Status.NOT_VULNERABLE
    later = datetime.now(UTC) + timedelta(days=800)
    monkeypatch.setattr(clock, "now", lambda: later)
    result, status = run_check(ExpiredCertificatePresent(), session, REGION)
    assert status is Status.VULNERABLE and not by_id(result)[arn].compliant


def test_transparency(session: AccountSession, acm: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    on = request(acm, "on.example.com")
    off = request(
        acm, "off.example.com", Options={"CertificateTransparencyLoggingPreference": "DISABLED"}
    )
    result, status = run_check(TransparencyLoggingDisabled(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert res[on].compliant and not res[off].compliant


def test_transparency_skips_private_and_unknown(
    session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    certs = [fake("arn:c/imp", Type="IMPORTED"), fake("arn:c/unknown")]
    monkeypatch.setattr(AcmCollector, "certificates", lambda self: certs)
    result, status = run_check(TransparencyLoggingDisabled(), session, REGION)
    assert status is Status.VULNERABLE
    assert [r.id for r in result.resources] == ["arn:c/unknown"]
    assert any("skipped" in n for n in result.notes)
    monkeypatch.setattr(AcmCollector, "certificates", lambda self: certs[:1])
    _, status = run_check(TransparencyLoggingDisabled(), session, REGION)
    assert status is Status.NOT_APPLICABLE


def test_transparency_clean(session: AccountSession, acm: Any) -> None:
    request(acm, "on.example.com")
    _, status = run_check(TransparencyLoggingDisabled(), session, REGION)
    assert status is Status.NOT_VULNERABLE


@pytest.mark.parametrize(
    "check",
    [
        ExpiredCertificatePresent,
        TransparencyLoggingDisabled,
        AwsAcmCertificatesRenewal30DaysBeforeExpiration,
    ],
)
def test_no_certificates_and_denied(
    session: AccountSession, aws: None, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, AcmCollector, "certificates", "acm")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR


def test_describe_denied_is_error(
    session: AccountSession, acm: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    request(acm, "a.example.com")
    deny(monkeypatch, AcmCollector, "describe", "acm")
    _, status = run_check(ExpiredCertificatePresent(), session, REGION)
    assert status is Status.ERROR


def test_renewal_window(
    session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = datetime.now(UTC)
    certs = [
        fake("arn:c/soon", NotAfter=now + timedelta(days=10), Status="ISSUED"),
        fake("arn:c/gone", NotAfter=now - timedelta(days=2), Status="EXPIRED"),
        fake(
            "arn:c/failed",
            NotAfter=now + timedelta(days=200),
            Status="ISSUED",
            RenewalSummary={"RenewalStatus": "FAILED"},
        ),
        fake("arn:c/nodate", Status="ISSUED"),
        fake("arn:c/pending", Status="PENDING_VALIDATION"),
        fake("arn:c/ok", NotAfter=now + timedelta(days=90), Status="ISSUED"),
        fake(
            "arn:c/imp",
            NotAfter=now + timedelta(days=5),
            Status="ISSUED",
            Type="IMPORTED",
            RenewalEligibility="INELIGIBLE",
        ),
    ]
    monkeypatch.setattr(AcmCollector, "certificates", lambda self: certs)
    result, status = run_check(AwsAcmCertificatesRenewal30DaysBeforeExpiration(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res["arn:c/soon"].compliant and "expires in" in res["arn:c/soon"].reason
    assert not res["arn:c/gone"].compliant and "expired 2 day" in res["arn:c/gone"].reason
    assert not res["arn:c/failed"].compliant and "FAILED" in res["arn:c/failed"].reason
    assert not res["arn:c/nodate"].compliant
    assert "Not eligible" in res["arn:c/imp"].reason
    assert res["arn:c/pending"].compliant and res["arn:c/ok"].compliant
    assert res["arn:c/ok"].details["renewal_window_days"] == 30


def test_renewal_window_clean_with_moto(session: AccountSession, acm: Any) -> None:
    request(acm, "a.example.com")
    _, status = run_check(AwsAcmCertificatesRenewal30DaysBeforeExpiration(), session, REGION)
    assert status is Status.NOT_VULNERABLE
