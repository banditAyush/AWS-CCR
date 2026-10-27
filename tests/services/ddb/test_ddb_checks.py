"""DDB-01 CMK encryption, DDB-02 backups/PITR and DDB-03 deletion protection."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.backup.collector import BackupCollector
from awsccr.services.ddb.checks.backup_and_restore_not_enabled import (
    BackupAndRestoreNotEnabled,
)
from awsccr.services.ddb.checks.table_deletion_protection_disabled import (
    TableDeletionProtectionDisabled,
)
from awsccr.services.ddb.checks.table_encryption_not_using_cmks import (
    TableEncryptionNotUsingCmks,
)
from awsccr.services.ddb.collector import DynamoDbCollector
from awsccr.services.kms.collector import KmsCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
ALL_CHECKS = [
    TableEncryptionNotUsingCmks,
    BackupAndRestoreNotEnabled,
    TableDeletionProtectionDisabled,
]


@pytest.fixture
def ddb(aws: None) -> Any:
    return boto3.client("dynamodb", region_name=REGION)


@pytest.fixture
def protected(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """moto does not implement ListProtectedResources; stub it."""
    arns: list[str] = []
    monkeypatch.setattr(
        BackupCollector,
        "protected_resources",
        lambda self: [{"ResourceArn": a} for a in arns],
    )
    return arns


def table(ddb: Any, name: str, **kw: Any) -> str:
    arn: str = ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "k", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "k", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        **kw,
    )["TableDescription"]["TableArn"]
    return arn


def by_name(result: Any) -> dict[str, Any]:
    return {r.name: r for r in result.resources}


def test_encryption(session: AccountSession, ddb: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    table(ddb, "owned")
    table(ddb, "cmk", SSESpecification={"Enabled": True, "SSEType": "KMS", "KMSMasterKeyId": cmk})
    result, status = run_check(TableEncryptionNotUsingCmks(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["owned"].compliant and "AWS owned" in res["owned"].reason
    assert res["cmk"].compliant and res["cmk"].arn.endswith("table/cmk")


def test_encryption_aws_managed(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(DynamoDbCollector, "table_names", lambda self: ["t"])
    monkeypatch.setattr(
        DynamoDbCollector,
        "table",
        lambda self, n: {
            "TableName": n,
            "TableArn": "arn:aws:dynamodb:us-east-1:123456789012:table/t",
            "SSEDescription": {"Status": "ENABLED", "SSEType": "KMS", "KMSMasterKeyArn": "k1"},
        },
    )
    monkeypatch.setattr(KmsCollector, "describe_key", lambda self, k: {"KeyManager": "AWS"})
    result, status = run_check(TableEncryptionNotUsingCmks(), session, REGION)
    assert status is Status.VULNERABLE and "AWS managed" in result.resources[0].reason
    deny(monkeypatch, KmsCollector, "describe_key", "kms")
    result, status = run_check(TableEncryptionNotUsingCmks(), session, REGION)
    assert status is Status.ERROR and not result.resources


def test_encryption_clean(session: AccountSession, ddb: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    table(ddb, "cmk", SSESpecification={"Enabled": True, "SSEType": "KMS", "KMSMasterKeyId": cmk})
    _, status = run_check(TableEncryptionNotUsingCmks(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def pitr(ddb: Any, name: str) -> None:
    ddb.update_continuous_backups(
        TableName=name, PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True}
    )


def test_backups(session: AccountSession, ddb: Any, protected: list[str]) -> None:
    table(ddb, "both")
    pitr(ddb, "both")
    ddb.create_backup(TableName="both", BackupName="both-backup")
    table(ddb, "pitr-only")
    pitr(ddb, "pitr-only")
    protected.append(table(ddb, "backup-only"))
    table(ddb, "none")
    result, status = run_check(BackupAndRestoreNotEnabled(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["both"].compliant and res["both"].details["dynamodb_backups"] == 1
    assert res["pitr-only"].details["rating_condition"] == "Either backups or PITR enabled"
    assert res["backup-only"].details["rating_condition"] == "Either backups or PITR enabled"
    assert res["none"].details["rating_condition"] == "No backups or PITR"


def test_backups_clean(session: AccountSession, ddb: Any, protected: list[str]) -> None:
    protected.append(table(ddb, "t"))
    pitr(ddb, "t")
    _, status = run_check(BackupAndRestoreNotEnabled(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_backups_sources_unreadable(
    session: AccountSession, ddb: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    table(ddb, "t")
    pitr(ddb, "t")
    deny(monkeypatch, BackupCollector, "protected_resources", "backup")
    deny(monkeypatch, DynamoDbCollector, "backups", "dynamodb")
    result, status = run_check(BackupAndRestoreNotEnabled(), session, REGION)
    # Vulnerable either way (PITR only, backups unknown); the errors are kept.
    assert status is Status.VULNERABLE
    assert result.resources[0].details["aws_backup_recovery_points"] is None
    assert len(result.errors) == 2


def test_backups_pitr_denied(
    session: AccountSession, ddb: Any, protected: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    table(ddb, "t")
    deny(monkeypatch, DynamoDbCollector, "continuous_backups", "dynamodb")
    result, status = run_check(BackupAndRestoreNotEnabled(), session, REGION)
    assert status is Status.ERROR and not result.resources


def test_deletion_protection(session: AccountSession, ddb: Any) -> None:
    table(ddb, "on", DeletionProtectionEnabled=True)
    table(ddb, "off")
    result, status = run_check(TableDeletionProtectionDisabled(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["on"].compliant and not res["off"].compliant


def test_deletion_protection_clean(session: AccountSession, ddb: Any) -> None:
    table(ddb, "on", DeletionProtectionEnabled=True)
    _, status = run_check(TableDeletionProtectionDisabled(), session, REGION)
    assert status is Status.NOT_VULNERABLE


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_no_tables_and_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, DynamoDbCollector, "table_names", "dynamodb")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_describe_denied(
    session: AccountSession,
    ddb: Any,
    check: type,
    protected: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    table(ddb, "t")
    deny(monkeypatch, DynamoDbCollector, "table", "dynamodb")
    result, status = run_check(check(), session, REGION)
    assert status is Status.ERROR and not result.resources
