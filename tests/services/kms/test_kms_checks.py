"""KMS-01 rotation and KMS-02 exposed key policies."""

from __future__ import annotations

import json
from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.kms.checks.cmk_exposed import CmkExposed
from awsccr.services.kms.checks.key_rotation_disabled import KeyRotationDisabled
from awsccr.services.kms.collector import KmsCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
FOREIGN = "7777" + "8888" + "9999"


@pytest.fixture
def kms(aws: None) -> Any:
    return boto3.client("kms", region_name=REGION)


def key(kms: Any, desc: str, **kw: Any) -> str:
    kid: str = kms.create_key(Description=desc, **kw)["KeyMetadata"]["KeyId"]
    return kid


def test_rotation(session: AccountSession, kms: Any) -> None:
    rotated = key(kms, "rotated")
    kms.enable_key_rotation(KeyId=rotated)
    plain = key(kms, "plain")
    asym = key(kms, "signing", KeySpec="RSA_2048", KeyUsage="SIGN_VERIFY")
    result, status = run_check(KeyRotationDisabled(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.id: r for r in result.resources}
    assert res[rotated].compliant and not res[plain].compliant and asym not in res
    assert any("skipped" in n for n in result.notes)


def test_rotation_clean(session: AccountSession, kms: Any) -> None:
    kms.enable_key_rotation(KeyId=key(kms, "rotated"))
    _, status = run_check(KeyRotationDisabled(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def policy(*stmts: dict[str, Any]) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "Root",
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                    "Action": "kms:*",
                    "Resource": "*",
                },
                *stmts,
            ],
        }
    )


def test_exposed(session: AccountSession, kms: Any) -> None:
    public = key(
        kms,
        "public",
        Policy=policy(
            {
                "Sid": "Anyone",
                "Effect": "Allow",
                "Principal": "*",
                "Action": "kms:Decrypt",
                "Resource": "*",
            }
        ),
    )
    shared = key(
        kms,
        "shared",
        Policy=policy(
            {
                "Sid": "Partner",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{FOREIGN}:root"},
                "Action": "kms:Decrypt",
                "Resource": "*",
            }
        ),
    )
    private = key(kms, "private", Policy=policy())
    result, status = run_check(CmkExposed(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.id: r for r in result.resources}
    assert not res[public].compliant and "Anyone" in res[public].reason
    assert not res[shared].compliant and res[shared].details["foreign_accounts"] == [FOREIGN]
    assert res[private].compliant


def test_exposed_clean(session: AccountSession, kms: Any) -> None:
    key(kms, "private", Policy=policy())
    _, status = run_check(CmkExposed(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_aws_managed_and_pending_deletion_skipped(
    session: AccountSession, kms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        KmsCollector,
        "all_keys",
        lambda self: [
            {"KeyId": "a", "KeyManager": "AWS", "KeyState": "Enabled"},
            {"KeyId": "b", "KeyManager": "CUSTOMER", "KeyState": "PendingDeletion"},
        ],
    )
    for check in (KeyRotationDisabled, CmkExposed):
        _, status = run_check(check(), session, REGION)
        assert status is Status.NOT_APPLICABLE


@pytest.mark.parametrize("check", [KeyRotationDisabled, CmkExposed])
def test_no_keys_and_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch, aws: None
) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, KmsCollector, "all_keys", "kms")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR


def test_policy_denied_is_error(
    session: AccountSession, kms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    key(kms, "k")
    deny(monkeypatch, KmsCollector, "key_policy", "kms")
    result, status = run_check(CmkExposed(), session, REGION)
    assert status is Status.ERROR and not result.resources
