"""SM-01 CMK encryption and SM-02 rotation (metadata only)."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.aws_helpers import RECORDER
from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.kms.collector import KmsCollector
from awsccr.services.sm.checks.secret_rotation_not_enabled import SecretRotationNotEnabled
from awsccr.services.sm.checks.secrets_not_encrypted_using_cmk import (
    SecretsNotEncryptedUsingCmk,
)
from awsccr.services.sm.collector import SecretsManagerCollector
from tests.helpers import by_id, deny, run_check

REGION = "us-east-1"
FOREIGN = "1111" + "2222" + "3333"
VALUE = "not-a-real-secret"  # pragma: allowlist secret


@pytest.fixture
def sm(aws: None) -> Any:
    return boto3.client("secretsmanager", region_name=REGION)


def secret(sm: Any, name: str, **kw: Any) -> str:
    arn: str = sm.create_secret(Name=name, SecretString=VALUE, **kw)["ARN"]
    return arn


def test_cmk(session: AccountSession, sm: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    default = secret(sm, "default")
    managed = secret(sm, "managed", KmsKeyId="alias/aws/secretsmanager")
    custom = secret(sm, "custom", KmsKeyId=cmk)
    foreign = secret(sm, "foreign", KmsKeyId=f"arn:aws:kms:us-east-1:{FOREIGN}:key/abc")
    result, status = run_check(SecretsNotEncryptedUsingCmk(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res[default].compliant and not res[managed].compliant
    assert res[custom].compliant and res[custom].name == "custom"
    assert res[foreign].compliant
    assert all(op.method != "get_secret_value" for op in RECORDER.operations())
    assert all(VALUE not in str(r.as_dict()) for r in result.resources)


def test_cmk_clean(session: AccountSession, sm: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["KeyId"]
    secret(sm, "custom", KmsKeyId=cmk)
    _, status = run_check(SecretsNotEncryptedUsingCmk(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_cmk_key_unreadable(
    session: AccountSession, sm: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["KeyId"]
    secret(sm, "custom", KmsKeyId=cmk)
    deny(monkeypatch, KmsCollector, "describe_key", "kms")
    result, status = run_check(SecretsNotEncryptedUsingCmk(), session, REGION)
    assert status is Status.ERROR and not result.resources


def test_rotation(session: AccountSession, sm: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        SecretsManagerCollector,
        "secrets",
        lambda self: [
            {"ARN": "arn:aws:secretsmanager:us-east-1:123456789012:secret:a-1", "Name": "a"},
            {
                "ARN": "arn:aws:secretsmanager:us-east-1:123456789012:secret:b-1",
                "Name": "b",
                "RotationEnabled": True,
                "RotationRules": {"AutomaticallyAfterDays": 30},
            },
        ],
    )
    result, status = run_check(SecretRotationNotEnabled(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.name: r for r in result.resources}
    assert not res["a"].compliant and res["b"].compliant
    assert any("external services" in n for n in result.notes)


def test_rotation_moto_default_is_vulnerable(session: AccountSession, sm: Any) -> None:
    secret(sm, "plain")
    _, status = run_check(SecretRotationNotEnabled(), session, REGION)
    assert status is Status.VULNERABLE


def test_rotation_clean(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        SecretsManagerCollector,
        "secrets",
        lambda self: [
            {
                "ARN": "arn:aws:secretsmanager:us-east-1:123456789012:secret:b-1",
                "Name": "b",
                "RotationEnabled": True,
            }
        ],
    )
    _, status = run_check(SecretRotationNotEnabled(), session, REGION)
    assert status is Status.NOT_VULNERABLE


@pytest.mark.parametrize("check", [SecretsNotEncryptedUsingCmk, SecretRotationNotEnabled])
def test_no_secrets_and_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, SecretsManagerCollector, "secrets", "secretsmanager")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR
