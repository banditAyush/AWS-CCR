"""GLUE-01 Data Catalog encryption and GLUE-02 security configurations."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.glue.checks.data_catalog_encryption import DataCatalogEncryption
from awsccr.services.glue.checks.security_configuration_not_defined import (
    SecurityConfigurationNotDefined,
)
from awsccr.services.glue.collector import GlueCollector
from awsccr.services.kms.collector import KmsCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"


@pytest.fixture
def glue(aws: None) -> Any:
    return boto3.client("glue", region_name=REGION)


def settings(monkeypatch: pytest.MonkeyPatch, mode: str, key: str | None, pwd: bool) -> None:
    at_rest: dict[str, Any] = {"CatalogEncryptionMode": mode}
    if key:
        at_rest["SseAwsKmsKeyId"] = key
    monkeypatch.setattr(
        GlueCollector,
        "catalog_encryption",
        lambda self: {
            "EncryptionAtRest": at_rest,
            "ConnectionPasswordEncryption": {"ReturnConnectionPasswordEncrypted": pwd},
        },
    )


def test_catalog_default_disabled(session: AccountSession, glue: Any) -> None:
    result, status = run_check(DataCatalogEncryption(), session, REGION)
    assert status is Status.VULNERABLE
    (res,) = result.resources
    assert res.details["rating_condition"] == "No encryption present"
    assert res.name == "Glue Data Catalog (us-east-1)"


def test_catalog_cmk(session: AccountSession, glue: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    glue.put_data_catalog_encryption_settings(
        DataCatalogEncryptionSettings={
            "EncryptionAtRest": {"CatalogEncryptionMode": "SSE-KMS", "SseAwsKmsKeyId": cmk},
            "ConnectionPasswordEncryption": {
                "ReturnConnectionPasswordEncrypted": True,
                "AwsKmsKeyId": cmk,
            },
        }
    )
    result, status = run_check(DataCatalogEncryption(), session, REGION)
    assert status is Status.NOT_VULNERABLE, result.resources[0].reason


def test_catalog_aws_managed(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    settings(monkeypatch, "SSE-KMS", "alias/aws/glue", True)
    result, status = run_check(DataCatalogEncryption(), session, REGION)
    assert status is Status.VULNERABLE
    assert result.resources[0].details["rating_condition"] == "Encryption present, not using CMK"


def test_catalog_password_off(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    settings(monkeypatch, "SSE-KMS", None, False)
    result, status = run_check(DataCatalogEncryption(), session, REGION)
    assert status is Status.VULNERABLE
    res = result.resources[0]
    assert res.details["rating_condition"] == "No encryption present"
    assert "password" in res.reason and "AWS managed" in res.reason


def test_catalog_errors(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    settings(monkeypatch, "SSE-KMS", "k1", True)
    deny(monkeypatch, KmsCollector, "describe_key", "kms")
    _, status = run_check(DataCatalogEncryption(), session, REGION)
    assert status is Status.ERROR
    deny(monkeypatch, GlueCollector, "catalog_encryption", "glue")
    result, status = run_check(DataCatalogEncryption(), session, REGION)
    assert status is Status.ERROR and not result.resources


FULL = {
    "S3Encryption": [{"S3EncryptionMode": "SSE-S3"}],
    "CloudWatchEncryption": {"CloudWatchEncryptionMode": "SSE-KMS", "KmsKeyArn": "arn:k"},
    "JobBookmarksEncryption": {"JobBookmarksEncryptionMode": "CSE-KMS", "KmsKeyArn": "arn:k"},
}


def job(glue: Any, name: str, sc: str | None = None) -> None:
    kw = {"SecurityConfiguration": sc} if sc else {}
    glue.create_job(Name=name, Role="role", Command={"Name": "glueetl"}, **kw)


def test_security_configuration(session: AccountSession, glue: Any) -> None:
    glue.create_security_configuration(Name="full", EncryptionConfiguration=FULL)
    glue.create_security_configuration(
        Name="s3only", EncryptionConfiguration={"S3Encryption": FULL["S3Encryption"]}
    )
    job(glue, "good", "full")
    job(glue, "partial", "s3only")
    job(glue, "missing", "gone")
    job(glue, "bare")
    glue.create_crawler(Name="crawl", Role="role", Targets={"S3Targets": [{"Path": "s3://b"}]})
    result, status = run_check(SecurityConfigurationNotDefined(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.name: r for r in result.resources}
    assert res["good (job)"].compliant
    assert res["partial (job)"].details["encryption_disabled"] == [
        "CloudWatch Logs",
        "job bookmarks",
    ]
    assert "does not exist" in res["missing (job)"].reason
    assert not res["bare (job)"].compliant and not res["crawl (crawler)"].compliant
    assert res["crawl (crawler)"].resource_type == "glue-crawler"


def test_security_configuration_clean(session: AccountSession, glue: Any) -> None:
    glue.create_security_configuration(Name="full", EncryptionConfiguration=FULL)
    job(glue, "good", "full")
    _, status = run_check(SecurityConfigurationNotDefined(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_security_configuration_none_and_denied(
    session: AccountSession, glue: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, status = run_check(SecurityConfigurationNotDefined(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    job(glue, "j")
    deny(monkeypatch, GlueCollector, "security_configurations", "glue")
    _, status = run_check(SecurityConfigurationNotDefined(), session, REGION)
    assert status is Status.ERROR
    deny(monkeypatch, GlueCollector, "jobs", "glue")
    _, status = run_check(SecurityConfigurationNotDefined(), session, REGION)
    assert status is Status.ERROR
