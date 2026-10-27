"""EFS-01 encryption and EFS-02 backups."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.backup.collector import BackupCollector
from awsccr.services.efs.checks.backup_disabled import BackupDisabled
from awsccr.services.efs.checks.file_system_encryption import FileSystemEncryption
from awsccr.services.efs.collector import EfsCollector
from awsccr.services.kms.collector import KmsCollector
from awsccr.shared.backups import NO_BACKUPS, PARTIAL
from tests.helpers import deny, run_check

REGION = "us-east-1"


@pytest.fixture
def efs(aws: None) -> Any:
    return boto3.client("efs", region_name=REGION)


def make_fs(efs: Any, token: str, **kw: Any) -> dict[str, Any]:
    fs: dict[str, Any] = efs.create_file_system(
        CreationToken=token, Tags=[{"Key": "Name", "Value": token}], **kw
    )
    return fs


def test_encryption(session: AccountSession, efs: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    plain = make_fs(efs, "plain")
    managed = make_fs(efs, "managed", Encrypted=True)
    custom = make_fs(efs, "custom", Encrypted=True, KmsKeyId=cmk)
    result, status = run_check(FileSystemEncryption(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.id: r for r in result.resources}
    assert res[plain["FileSystemId"]].details["rating_condition"] == "No encryption present"
    assert res[plain["FileSystemId"]].name == f"plain ({plain['FileSystemId']})"
    assert not res[managed["FileSystemId"]].compliant
    assert (
        res[managed["FileSystemId"]].details["rating_condition"]
        == "Encryption present, not using CMK"
    )
    assert res[custom["FileSystemId"]].compliant


def test_encryption_aws_managed_key(
    session: AccountSession, efs: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_fs(efs, "fs", Encrypted=True, KmsKeyId="arn:aws:kms:us-east-1:123456789012:key/abc")
    monkeypatch.setattr(KmsCollector, "describe_key", lambda self, k: {"KeyManager": "AWS"})
    result, status = run_check(FileSystemEncryption(), session, REGION)
    assert status is Status.VULNERABLE
    assert result.resources[0].details["key_manager"] == "AWS"


def test_encryption_clean_and_key_error(
    session: AccountSession, efs: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    make_fs(efs, "custom", Encrypted=True, KmsKeyId=cmk)
    _, status = run_check(FileSystemEncryption(), session, REGION)
    assert status is Status.NOT_VULNERABLE
    deny(monkeypatch, KmsCollector, "describe_key", "kms")
    result, status = run_check(FileSystemEncryption(), session, REGION)
    assert status is Status.ERROR and not result.resources


def test_backup(session: AccountSession, efs: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    on = make_fs(efs, "on")
    off = make_fs(efs, "off")
    other = make_fs(efs, "other")
    status_by_id = {on["FileSystemId"]: "ENABLED", off["FileSystemId"]: "DISABLED"}
    monkeypatch.setattr(
        EfsCollector, "backup_policy_status", lambda self, fs_id: status_by_id.get(fs_id)
    )
    monkeypatch.setattr(
        BackupCollector,
        "protected_resources",
        lambda self: [{"ResourceArn": other["FileSystemArn"]}],
    )
    result, status = run_check(BackupDisabled(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.id: r for r in result.resources}
    assert res[on["FileSystemId"]].compliant
    assert res[off["FileSystemId"]].details["rating_condition"] == NO_BACKUPS
    assert res[other["FileSystemId"]].details["rating_condition"] == PARTIAL
    assert "not configured" in res[other["FileSystemId"]].reason


def test_backup_policy_not_found_is_disabled(
    session: AccountSession, efs: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_fs(efs, "fs")  # moto: DescribeBackupPolicy -> PolicyNotFound
    monkeypatch.setattr(BackupCollector, "protected_resources", lambda self: [])
    result, status = run_check(BackupDisabled(), session, REGION)
    assert status is Status.VULNERABLE
    assert result.resources[0].details["backup_policy_status"] is None


def test_backup_clean(session: AccountSession, efs: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    make_fs(efs, "fs")
    monkeypatch.setattr(EfsCollector, "backup_policy_status", lambda self, fs_id: "ENABLED")
    monkeypatch.setattr(BackupCollector, "protected_resources", lambda self: [])
    _, status = run_check(BackupDisabled(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_backup_aws_backup_unreadable_is_error(
    session: AccountSession, efs: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_fs(efs, "fs")
    monkeypatch.setattr(EfsCollector, "backup_policy_status", lambda self, fs_id: "ENABLED")
    deny(monkeypatch, BackupCollector, "protected_resources", "backup")
    result, status = run_check(BackupDisabled(), session, REGION)
    assert status is Status.ERROR and result.resources[0].compliant


def test_backup_policy_denied(
    session: AccountSession, efs: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_fs(efs, "fs")
    monkeypatch.setattr(BackupCollector, "protected_resources", lambda self: [])
    deny(monkeypatch, EfsCollector, "backup_policy_status", "efs")
    result, status = run_check(BackupDisabled(), session, REGION)
    assert status is Status.ERROR and not result.resources


@pytest.mark.parametrize("check", [FileSystemEncryption, BackupDisabled])
def test_no_file_systems_and_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, EfsCollector, "file_systems", "efs")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR
