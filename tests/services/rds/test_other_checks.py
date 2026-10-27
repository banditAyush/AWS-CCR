"""RDS-03/04 snapshots, RDS-05 clusters, RDS-07 TLS, RDS-09 backups, RDS-10 encryption,
plus no-resource and access-denied cases for every RDS check."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.backup.collector import BackupCollector
from awsccr.services.kms.collector import KmsCollector
from awsccr.services.rds.checks.aurora_cluster_deletion_protection_disabled import (
    AuroraClusterDeletionProtectionDisabled as ClusterProtection,
)
from awsccr.services.rds.checks.backups_disabled import BackupsDisabled
from awsccr.services.rds.checks.iam_database_authentication_disabled import (
    IamDatabaseAuthenticationDisabled,
)
from awsccr.services.rds.checks.rds_auto_minor_version_upgrade_disabled import (
    RdsAutoMinorVersionUpgradeDisabled,
)
from awsccr.services.rds.checks.rds_instance_deletion_protection_disabled import (
    RdsInstanceDeletionProtectionDisabled,
)
from awsccr.services.rds.checks.rds_instance_encryption import RdsInstanceEncryption
from awsccr.services.rds.checks.rds_instance_in_public_subnet import RdsInstanceInPublicSubnet
from awsccr.services.rds.checks.rds_instance_publicly_accessible import (
    RdsInstancePubliclyAccessible,
)
from awsccr.services.rds.checks.rds_instances_are_using_default_ports import (
    RdsInstancesAreUsingDefaultPorts,
)
from awsccr.services.rds.checks.rds_log_exports_disabled import RdsLogExportsDisabled
from awsccr.services.rds.checks.rds_sg_allowing_unrestricted_access import (
    RdsSgAllowingUnrestrictedAccess,
)
from awsccr.services.rds.checks.rds_snapshot_encryption_disabled import (
    RdsSnapshotEncryptionDisabled as SnapshotEncryption,
)
from awsccr.services.rds.checks.rds_snapshots_publicly_accessible import (
    RdsSnapshotsPubliclyAccessible as PublicSnapshots,
)
from awsccr.services.rds.checks.transport_encryption_disabled import (
    TransportEncryptionDisabled as Tls,
)
from awsccr.services.rds.collector import RdsCollector
from tests.helpers import deny, run_check
from tests.services.rds.conftest import REGION, cluster, db

ALL_CHECKS = [
    RdsInstancePubliclyAccessible,
    RdsSgAllowingUnrestrictedAccess,
    PublicSnapshots,
    SnapshotEncryption,
    ClusterProtection,
    RdsInstanceDeletionProtectionDisabled,
    Tls,
    RdsAutoMinorVersionUpgradeDisabled,
    BackupsDisabled,
    RdsInstanceEncryption,
    RdsInstanceInPublicSubnet,
    IamDatabaseAuthenticationDisabled,
    RdsLogExportsDisabled,
    RdsInstancesAreUsingDefaultPorts,
]


def by_name(result: Any) -> dict[str, Any]:
    return {r.name: r for r in result.resources}


def test_public_snapshots(session: AccountSession, rds: Any) -> None:
    db(rds, "src")
    rds.create_db_snapshot(DBInstanceIdentifier="src", DBSnapshotIdentifier="shared-all")
    rds.modify_db_snapshot_attribute(
        DBSnapshotIdentifier="shared-all", AttributeName="restore", ValuesToAdd=["all"]
    )
    rds.create_db_snapshot(DBInstanceIdentifier="src", DBSnapshotIdentifier="private")
    result, status = run_check(PublicSnapshots(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["shared-all"].compliant
    assert res["shared-all"].details["rating_condition"] == "Snapshot Not Encrypted"
    assert res["private"].compliant
    assert all(r.details["source"] == "src" for r in result.resources)


def test_public_snapshots_clean(session: AccountSession, rds: Any) -> None:
    db(rds, "src")
    rds.create_db_snapshot(DBInstanceIdentifier="src", DBSnapshotIdentifier="private")
    _, status = run_check(PublicSnapshots(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_snapshot_encryption(session: AccountSession, rds: Any) -> None:
    key = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["KeyId"]
    db(rds, "plain")
    db(rds, "enc", StorageEncrypted=True, KmsKeyId=key)
    rds.create_db_snapshot(DBInstanceIdentifier="plain", DBSnapshotIdentifier="plain-snap")
    rds.create_db_snapshot(DBInstanceIdentifier="enc", DBSnapshotIdentifier="enc-snap")
    result, status = run_check(SnapshotEncryption(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["plain-snap"].compliant and res["enc-snap"].compliant


def test_snapshot_encryption_clean(session: AccountSession, rds: Any) -> None:
    key = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["KeyId"]
    db(rds, "enc", StorageEncrypted=True, KmsKeyId=key, BackupRetentionPeriod=0)
    rds.create_db_snapshot(DBInstanceIdentifier="enc", DBSnapshotIdentifier="enc-snap")
    _, status = run_check(SnapshotEncryption(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_cluster_deletion_protection(session: AccountSession, rds: Any) -> None:
    cluster(rds, "open")
    cluster(rds, "guarded", DeletionProtection=True)
    result, status = run_check(ClusterProtection(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["open"].compliant and res["guarded"].compliant


def test_cluster_deletion_protection_clean(session: AccountSession, rds: Any) -> None:
    cluster(rds, "guarded", DeletionProtection=True)
    _, status = run_check(ClusterProtection(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def param_group(rds: Any, name: str, family: str, param: str, value: str) -> str:
    rds.create_db_parameter_group(
        DBParameterGroupName=name, DBParameterGroupFamily=family, Description=name
    )
    rds.modify_db_parameter_group(
        DBParameterGroupName=name,
        Parameters=[{"ParameterName": param, "ParameterValue": value, "ApplyMethod": "immediate"}],
    )
    return name


def test_transport_encryption(session: AccountSession, rds: Any) -> None:
    db(
        rds,
        "pg-tls",
        DBParameterGroupName=param_group(rds, "pg-on", "postgres16", "rds.force_ssl", "1"),
    )
    db(
        rds,
        "pg-plain",
        DBParameterGroupName=param_group(rds, "pg-off", "postgres16", "rds.force_ssl", "0"),
    )
    db(
        rds,
        "my-tls",
        engine="mysql",
        DBParameterGroupName=param_group(
            rds, "my-on", "mysql8.0", "require_secure_transport", "ON"
        ),
    )
    db(rds, "ora", engine="oracle-ee", LicenseModel="bring-your-own-license")
    result, status = run_check(Tls(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["pg-tls"].compliant and res["my-tls"].compliant
    assert not res["pg-plain"].compliant and "rds.force_ssl=0" in res["pg-plain"].reason
    assert res["ora"].details["manual_verification_required"]


def test_transport_encryption_manual_review(session: AccountSession, rds: Any) -> None:
    db(
        rds,
        "pg-tls",
        DBParameterGroupName=param_group(rds, "pg-on", "postgres16", "rds.force_ssl", "1"),
    )
    _, status = run_check(Tls(), session, REGION)
    assert status is Status.MANUAL_REVIEW  # partial check with nothing vulnerable


def test_transport_encryption_aurora_uses_cluster_group(session: AccountSession, rds: Any) -> None:
    rds.create_db_cluster_parameter_group(
        DBClusterParameterGroupName="cpg",
        DBParameterGroupFamily="aurora-postgresql16",
        Description="cpg",
    )
    rds.modify_db_cluster_parameter_group(
        DBClusterParameterGroupName="cpg",
        Parameters=[
            {"ParameterName": "rds.force_ssl", "ParameterValue": "1", "ApplyMethod": "immediate"}
        ],
    )
    cluster(rds, "cl", DBClusterParameterGroupName="cpg")
    db(rds, "member", engine="aurora-postgresql", DBClusterIdentifier="cl")
    result, _ = run_check(Tls(), session, REGION)
    member = by_name(result)["member"]
    assert member.compliant and "cluster parameter group cpg" in member.reason


def test_backups(session: AccountSession, rds: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    db(rds, "backed", BackupRetentionPeriod=7)
    none = db(rds, "none", BackupRetentionPeriod=0)
    vaulted = db(rds, "vaulted", BackupRetentionPeriod=0)
    monkeypatch.setattr(
        BackupCollector,
        "protected_resources",
        lambda self: [{"ResourceArn": vaulted["DBInstanceArn"]}],
    )
    result, status = run_check(BackupsDisabled(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["backed"].compliant
    assert res["none"].details["rating_condition"] == "No backups or PITR"
    assert res["vaulted"].details["rating_condition"] == "Either backups or PITR enabled"
    assert none["DBInstanceArn"] not in [r.arn for r in result.resources if r.compliant]


def test_backups_clean(session: AccountSession, rds: Any) -> None:
    db(rds, "backed", BackupRetentionPeriod=7)
    cluster(rds, "cl", BackupRetentionPeriod=3)
    _, status = run_check(BackupsDisabled(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_backups_aws_backup_unreadable_is_error(
    session: AccountSession, rds: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    db(rds, "backed", BackupRetentionPeriod=7)
    deny(monkeypatch, BackupCollector, "protected_resources", "backup")
    result, status = run_check(BackupsDisabled(), session, REGION)
    assert status is Status.ERROR and by_name(result)["backed"].compliant


def test_instance_encryption(session: AccountSession, rds: Any) -> None:
    kms = boto3.client("kms", region_name=REGION)
    cmk = kms.create_key()["KeyMetadata"]["Arn"]
    db(rds, "cmk", StorageEncrypted=True, KmsKeyId=cmk)
    db(rds, "plain")
    result, status = run_check(RdsInstanceEncryption(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["cmk"].compliant and res["cmk"].details["key_manager"] == "CUSTOMER"
    assert res["plain"].details["rating_condition"] == "No encryption present"


def test_instance_encryption_aws_managed_key(
    session: AccountSession, rds: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    db(rds, "aws-key", StorageEncrypted=True, KmsKeyId=key)
    monkeypatch.setattr(KmsCollector, "describe_key", lambda self, k: {"KeyManager": "AWS"})
    result, status = run_check(RdsInstanceEncryption(), session, REGION)
    assert status is Status.VULNERABLE
    assert by_name(result)["aws-key"].details["rating_condition"] == (
        "Encryption present, not using CMK"
    )


def test_instance_encryption_cmk_is_manual_review(session: AccountSession, rds: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    db(rds, "cmk", StorageEncrypted=True, KmsKeyId=cmk)
    _, status = run_check(RdsInstanceEncryption(), session, REGION)
    assert status is Status.MANUAL_REVIEW  # partial: CMK verified, reviewer confirms


def test_instance_encryption_key_unreadable(
    session: AccountSession, rds: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    db(rds, "cmk", StorageEncrypted=True, KmsKeyId=cmk)
    deny(monkeypatch, KmsCollector, "describe_key", "kms")
    result, status = run_check(RdsInstanceEncryption(), session, REGION)
    assert status is Status.ERROR and not result.resources


def test_neptune_is_excluded(
    session: AccountSession, rds: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        RdsCollector,
        "instances",
        lambda self: [
            {"DBInstanceIdentifier": "graph", "Engine": "neptune", "PubliclyAccessible": True}
        ],
    )
    _, status = run_check(RdsInstancePubliclyAccessible(), session, REGION)
    assert status is Status.NOT_APPLICABLE


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_no_resources(session: AccountSession, check: type) -> None:
    _, status = run_check(check(), session, REGION)
    # Partial checks stay MANUAL_REVIEW even with nothing to evaluate (status order).
    partial = check in (Tls, RdsInstanceEncryption)
    assert status is (Status.MANUAL_REVIEW if partial else Status.NOT_APPLICABLE)


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_access_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    for method in ("instances", "clusters", "snapshots", "cluster_snapshots"):
        deny(monkeypatch, RdsCollector, method, "rds")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR
