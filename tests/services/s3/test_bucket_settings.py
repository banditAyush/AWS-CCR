"""S3 bucket settings: logging, versioning, MFA Delete, encryption, TLS, Object Lock."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.kms.collector import KmsCollector
from awsccr.services.s3.checks.bucket_encryption import BucketEncryption
from awsccr.services.s3.checks.mfa_delete_not_enabled import MfaDeleteNotEnabled
from awsccr.services.s3.checks.object_lock_disabled import ObjectLockDisabled
from awsccr.services.s3.checks.s3_bucket_server_access_logging_disabled import (
    S3BucketServerAccessLoggingDisabled as Logging,
)
from awsccr.services.s3.checks.s3_bucket_versioning_disabled import S3BucketVersioningDisabled
from awsccr.services.s3.checks.secure_transport_disabled import SecureTransportDisabled
from awsccr.services.s3.collector import S3Collector
from tests.helpers import by_id, deny, run_check
from tests.services.s3.conftest import bucket, policy, public_read

ALL_CHECKS = [
    Logging,
    S3BucketVersioningDisabled,
    MfaDeleteNotEnabled,
    BucketEncryption,
    SecureTransportDisabled,
    ObjectLockDisabled,
]
TLS_DENY = {
    "Sid": "DenyHttp",
    "Effect": "Deny",
    "Principal": "*",
    "Action": "s3:*",
    "Resource": ["arn:aws:s3:::b", "arn:aws:s3:::b/*"],
    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
}


def test_logging(session: AccountSession, s3: Any) -> None:
    bucket(s3, "logs-target", ACL="log-delivery-write")
    bucket(s3, "logged")
    s3.put_bucket_logging(
        Bucket="logged",
        BucketLoggingStatus={
            "LoggingEnabled": {"TargetBucket": "logs-target", "TargetPrefix": "x/"}
        },
    )
    bucket(s3, "public-unlogged")
    policy(s3, "public-unlogged", public_read("public-unlogged"))
    result, status = run_check(Logging(), session, region=None)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert res["logged"].compliant and res["logged"].details["target_bucket"] == "logs-target"
    assert not res["public-unlogged"].compliant
    assert res["public-unlogged"].details["bucket_is_public"] is True
    assert res["logs-target"].details["bucket_is_public"] is False


def test_logging_clean(session: AccountSession, s3: Any) -> None:
    bucket(s3, "logged", ACL="log-delivery-write")
    s3.put_bucket_logging(
        Bucket="logged",
        BucketLoggingStatus={"LoggingEnabled": {"TargetBucket": "logged", "TargetPrefix": "x/"}},
    )
    _, status = run_check(Logging(), session, region=None)
    assert status is Status.NOT_VULNERABLE


def test_versioning(session: AccountSession, s3: Any) -> None:
    bucket(s3, "versioned-on")
    s3.put_bucket_versioning(Bucket="versioned-on", VersioningConfiguration={"Status": "Enabled"})
    bucket(s3, "suspended")
    s3.put_bucket_versioning(Bucket="suspended", VersioningConfiguration={"Status": "Suspended"})
    bucket(s3, "never")
    result, status = run_check(S3BucketVersioningDisabled(), session, region=None)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert res["versioned-on"].compliant
    assert not res["suspended"].compliant and "suspended" in res["suspended"].reason
    assert not res["never"].compliant and res["never"].details["versioning"] == "Disabled"


def test_versioning_clean(session: AccountSession, s3: Any) -> None:
    bucket(s3, "versioned-on")
    s3.put_bucket_versioning(Bucket="versioned-on", VersioningConfiguration={"Status": "Enabled"})
    _, status = run_check(S3BucketVersioningDisabled(), session, region=None)
    assert status is Status.NOT_VULNERABLE


def versioning_stub(monkeypatch: pytest.MonkeyPatch, states: dict[str, dict[str, str]]) -> None:
    # moto cannot enable MFA Delete (needs a real MFA token), so versioning is stubbed.
    monkeypatch.setattr(S3Collector, "versioning", lambda self, b: states[b["Name"]])


def test_mfa_delete(session: AccountSession, s3: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    bucket(s3, "mfa")
    bucket(s3, "versioned")
    bucket(s3, "plain")
    versioning_stub(
        monkeypatch,
        {
            "mfa": {"Status": "Enabled", "MFADelete": "Enabled"},
            "versioned": {"Status": "Enabled", "MFADelete": "Disabled"},
            "plain": {},
        },
    )
    result, status = run_check(MfaDeleteNotEnabled(), session, region=None)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert res["mfa"].compliant
    assert not res["versioned"].compliant and "versioning Enabled" in res["versioned"].reason
    assert not res["plain"].compliant and res["plain"].details["versioning"] == "Disabled"


def test_mfa_delete_clean(
    session: AccountSession, s3: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    bucket(s3, "mfa")
    versioning_stub(monkeypatch, {"mfa": {"Status": "Enabled", "MFADelete": "Enabled"}})
    _, status = run_check(MfaDeleteNotEnabled(), session, region=None)
    assert status is Status.NOT_VULNERABLE


def sse(s3: Any, name: str, algorithm: str, key: str | None = None) -> None:
    rule: dict[str, Any] = {"SSEAlgorithm": algorithm}
    if key:
        rule["KMSMasterKeyID"] = key
    s3.put_bucket_encryption(
        Bucket=name,
        ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": rule}]},
    )


def test_encryption(session: AccountSession, s3: Any) -> None:
    key = boto3.client("kms", region_name="eu-west-1").create_key()["KeyMetadata"]["Arn"]
    bucket(s3, "cmk", region="eu-west-1")
    sse(s3, "cmk", "aws:kms", key)
    bucket(s3, "sse-s3")
    sse(s3, "sse-s3", "AES256")
    bucket(s3, "aws-key")
    sse(s3, "aws-key", "aws:kms")
    bucket(s3, "none")
    result, status = run_check(BucketEncryption(), session, region=None)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert res["cmk"].compliant and res["cmk"].details["key_manager"] == "CUSTOMER"
    assert (
        not res["sse-s3"].compliant and "not using CMK" in res["sse-s3"].details["rating_condition"]
    )
    assert not res["aws-key"].compliant and "AWS managed" in res["aws-key"].reason
    assert not res["none"].compliant
    assert res["none"].details["rating_condition"] == "Default encryption is not enabled"


def test_encryption_clean(session: AccountSession, s3: Any) -> None:
    key = boto3.client("kms", region_name="us-east-1").create_key()["KeyMetadata"]["KeyId"]
    bucket(s3, "cmk")
    sse(s3, "cmk", "aws:kms", key)
    _, status = run_check(BucketEncryption(), session, region=None)
    assert status is Status.NOT_VULNERABLE


def test_encryption_key_unreadable_is_error(
    session: AccountSession, s3: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    bucket(s3, "cmk")
    sse(s3, "cmk", "aws:kms", "arn:aws:kms:us-east-1:other-account:key/abc")
    deny(monkeypatch, KmsCollector, "describe_key", "kms")
    result, status = run_check(BucketEncryption(), session, region=None)
    assert status is Status.ERROR
    assert by_id(result)["cmk"].details["key_manager"] is None


def test_secure_transport(session: AccountSession, s3: Any) -> None:
    bucket(s3, "tls")
    policy(s3, "tls", TLS_DENY)
    bucket(s3, "tls-ifexists")
    policy(
        s3,
        "tls-ifexists",
        {**TLS_DENY, "Action": "*", "Condition": {"BoolIfExists": {"aws:SecureTransport": False}}},
    )
    bucket(s3, "wrong-action")
    policy(s3, "wrong-action", {**TLS_DENY, "Action": "s3:GetObject"})
    bucket(s3, "no-policy")
    result, status = run_check(SecureTransportDisabled(), session, region=None)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert res["tls"].compliant and res["tls-ifexists"].compliant
    assert not res["wrong-action"].compliant
    assert not res["no-policy"].compliant and "No bucket policy" in res["no-policy"].reason


def test_secure_transport_clean(session: AccountSession, s3: Any) -> None:
    bucket(s3, "tls")
    policy(s3, "tls", TLS_DENY)
    _, status = run_check(SecureTransportDisabled(), session, region=None)
    assert status is Status.NOT_VULNERABLE


def test_object_lock(session: AccountSession, s3: Any) -> None:
    bucket(s3, "locked", ObjectLockEnabledForBucket=True)
    bucket(s3, "unlocked")
    result, status = run_check(ObjectLockDisabled(), session, region=None)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert res["locked"].compliant and not res["unlocked"].compliant


def test_object_lock_clean(session: AccountSession, s3: Any) -> None:
    bucket(s3, "locked", ObjectLockEnabledForBucket=True)
    _, status = run_check(ObjectLockDisabled(), session, region=None)
    assert status is Status.NOT_VULNERABLE


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_no_buckets(session: AccountSession, check: type) -> None:
    _, status = run_check(check(), session, region=None)
    assert status is Status.NOT_APPLICABLE


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_list_buckets_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    deny(monkeypatch, S3Collector, "buckets", "s3")
    _, status = run_check(check(), session, region=None)
    assert status is Status.ERROR
