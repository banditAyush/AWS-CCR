"""SSM-01 parameter encryption (metadata only)."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.aws_helpers import RECORDER
from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.kms.collector import KmsCollector
from awsccr.services.ssm.checks.parameter_encryption import ParameterEncryption
from awsccr.services.ssm.collector import SsmCollector
from tests.helpers import by_id, deny, run_check

REGION = "us-east-1"
VALUE = "not-a-real-value"  # pragma: allowlist secret


@pytest.fixture
def ssm(aws: None) -> Any:
    return boto3.client("ssm", region_name=REGION)


def test_parameters(session: AccountSession, ssm: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["KeyId"]
    ssm.put_parameter(Name="/app/db_password", Value=VALUE, Type="String")
    ssm.put_parameter(Name="plain-list", Value="a,b", Type="StringList")
    ssm.put_parameter(Name="/app/managed", Value=VALUE, Type="SecureString")
    ssm.put_parameter(Name="/app/cmk", Value=VALUE, Type="SecureString", KeyId=cmk)
    result, status = run_check(ParameterEncryption(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    pw = res["/app/db_password"]
    assert pw.details["rating_condition"] == "No encryption present"
    assert pw.details["name_suggests_secret"] is True
    assert res["plain-list"].details["name_suggests_secret"] is False
    assert res["plain-list"].arn.endswith(":parameter/plain-list")
    managed = res["/app/managed"].details["rating_condition"]
    assert managed == "Encryption present, not using CMK"
    assert res["/app/cmk"].compliant
    assert all(VALUE not in str(r.as_dict()) for r in result.resources)
    assert not any(op.method.startswith("get_parameter") for op in RECORDER.operations())


def test_parameters_clean(session: AccountSession, ssm: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["KeyId"]
    ssm.put_parameter(Name="/app/cmk", Value=VALUE, Type="SecureString", KeyId=cmk)
    _, status = run_check(ParameterEncryption(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_key_unreadable(session: AccountSession, ssm: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["KeyId"]
    ssm.put_parameter(Name="/app/cmk", Value=VALUE, Type="SecureString", KeyId=cmk)
    deny(monkeypatch, KmsCollector, "describe_key", "kms")
    result, status = run_check(ParameterEncryption(), session, REGION)
    assert status is Status.ERROR and not result.resources


def test_none_and_denied(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    _, status = run_check(ParameterEncryption(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, SsmCollector, "parameters", "ssm")
    _, status = run_check(ParameterEncryption(), session, REGION)
    assert status is Status.ERROR
