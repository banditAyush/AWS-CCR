"""NEPTUNE-01..04 (Neptune via the RDS API)."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.neptune.checks.database_encryption import DatabaseEncryption as Encryption
from awsccr.services.neptune.checks.iam_authentication_disabled import (
    IamAuthenticationDisabled as IamAuth,
)
from awsccr.services.neptune.checks.insufficient_backup_retention_period import (
    InsufficientBackupRetentionPeriod as Retention,
)
from awsccr.services.neptune.checks.version_upgrade_disabled import (
    VersionUpgradeDisabled as Upgrade,
)
from awsccr.services.rds.collector import RdsCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
ALL_CHECKS = [IamAuth, Upgrade, Retention, Encryption]


def cluster(cid: str, **kw: Any) -> dict[str, Any]:
    return {
        "DBClusterIdentifier": cid,
        "Engine": "neptune",
        "DBClusterArn": f"arn:aws:rds:us-east-1:123456789012:cluster:{cid}",
        "IAMDatabaseAuthenticationEnabled": True,
        "BackupRetentionPeriod": 7,
        "StorageEncrypted": True,
        **kw,
    }


def instance(iid: str, **kw: Any) -> dict[str, Any]:
    return {
        "DBInstanceIdentifier": iid,
        "Engine": "neptune",
        "AutoMinorVersionUpgrade": True,
        "DBInstanceArn": f"arn:aws:rds:us-east-1:123456789012:db:{iid}",
        **kw,
    }


@pytest.fixture
def neptune(monkeypatch: pytest.MonkeyPatch, aws: None) -> Any:
    def install(clusters: list[dict[str, Any]], instances: list[dict[str, Any]]) -> None:
        pg = {"DBClusterIdentifier": "pg", "Engine": "aurora-postgresql"}
        monkeypatch.setattr(RdsCollector, "clusters", lambda self: [*clusters, pg])
        monkeypatch.setattr(RdsCollector, "instances", lambda self: instances)

    return install


def by_name(result: Any) -> dict[str, Any]:
    return {r.name: r for r in result.resources}


def test_findings(session: AccountSession, neptune: Any) -> None:
    key = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    neptune(
        [
            cluster("good", KmsKeyId=key),
            cluster(
                "bad",
                IAMDatabaseAuthenticationEnabled=False,
                BackupRetentionPeriod=1,
                StorageEncrypted=False,
            ),
        ],
        [instance("i-good"), instance("i-bad", AutoMinorVersionUpgrade=False)],
    )
    iam = by_name(run_check(IamAuth(), session, REGION)[0])
    upg = by_name(run_check(Upgrade(), session, REGION)[0])
    ret = by_name(run_check(Retention(), session, REGION)[0])
    enc = by_name(run_check(Encryption(), session, REGION)[0])
    assert iam["good"].compliant and not iam["bad"].compliant and "pg" not in iam
    assert upg["i-good"].compliant and not upg["i-bad"].compliant
    assert ret["good"].compliant and not ret["bad"].compliant
    assert (
        enc["good"].compliant and enc["bad"].details["rating_condition"] == "No encryption present"
    )


def test_clean(session: AccountSession, neptune: Any) -> None:
    key = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    neptune([cluster("good", KmsKeyId=key)], [instance("i-good")])
    for check in ALL_CHECKS:
        assert run_check(check(), session, REGION)[1] is Status.NOT_VULNERABLE, check.id


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_none_and_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch, aws: None
) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, RdsCollector, "clusters", "rds")
    deny(monkeypatch, RdsCollector, "instances", "rds")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR
