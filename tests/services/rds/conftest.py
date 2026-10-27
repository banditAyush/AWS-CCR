"""RDS test fixtures. moto lacks AWS Backup ListProtectedResources; it is stubbed."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.services.backup.collector import BackupCollector

REGION = "us-east-1"


@pytest.fixture(autouse=True)
def _no_aws_backup(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(BackupCollector, "protected_resources", lambda self: [])


@pytest.fixture
def rds(aws: None) -> Any:
    return boto3.client("rds", region_name=REGION)


@pytest.fixture
def ec2(aws: None) -> Any:
    return boto3.client("ec2", region_name=REGION)


def db(rds: Any, name: str, engine: str = "postgres", **kwargs: Any) -> dict[str, Any]:
    params: dict[str, Any] = {
        "DBInstanceIdentifier": name,
        "DBInstanceClass": "db.t3.micro",
        "Engine": engine,
        "AllocatedStorage": 20,
        **kwargs,
    }
    if not kwargs.get("DBClusterIdentifier"):
        params.update(MasterUsername="admin1", MasterUserPassword="x" * 12)
    inst: dict[str, Any] = rds.create_db_instance(**params)["DBInstance"]
    return inst


def cluster(
    rds: Any, name: str, engine: str = "aurora-postgresql", **kwargs: Any
) -> dict[str, Any]:
    c: dict[str, Any] = rds.create_db_cluster(
        DBClusterIdentifier=name,
        Engine=engine,
        MasterUsername="admin1",
        MasterUserPassword="x" * 12,
        **kwargs,
    )["DBCluster"]
    return c
