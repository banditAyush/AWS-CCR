"""EMR-01 public clusters and EMR-02 encryption."""

from __future__ import annotations

import json
from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.emr.checks.cluster_publicly_accessible import (
    ClusterPubliclyAccessible as Public,
)
from awsccr.services.emr.checks.emr_cluster_encryption import EmrClusterEncryption as Encryption
from awsccr.services.emr.collector import EmrCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
FULL = {
    "EncryptionConfiguration": {
        "EnableAtRestEncryption": True,
        "EnableInTransitEncryption": True,
        "AtRestEncryptionConfiguration": {
            "S3EncryptionConfiguration": {
                "EncryptionMode": "SSE-KMS",
                "AwsKmsKey": "arn:aws:kms:k",
            },
            "LocalDiskEncryptionConfiguration": {
                "EncryptionKeyProviderType": "AwsKms",
                "AwsKmsKey": "arn:aws:kms:k",
            },
        },
        "InTransitEncryptionConfiguration": {"TLSCertificateConfiguration": {}},
    }
}


def cluster(cid: str, dns: str = "", secconf: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "Id": cid,
        "Name": cid,
        "ClusterArn": f"arn:aws:elasticmapreduce:x:cluster/{cid}",
        "Status": {"State": "WAITING"},
        "MasterPublicDnsName": dns,
        "Ec2InstanceAttributes": {"Ec2SubnetId": "subnet-1"},
    }
    if secconf:
        out["SecurityConfiguration"] = secconf
    return out


@pytest.fixture
def clusters(monkeypatch: pytest.MonkeyPatch, aws: None) -> Any:
    def install(
        items: list[dict[str, Any]], confs: dict[str, dict[str, Any]] | None = None
    ) -> None:
        monkeypatch.setattr(EmrCollector, "clusters", lambda self: items)
        monkeypatch.setattr(
            EmrCollector, "security_configuration", lambda self, n: (confs or {})[n]
        )
        monkeypatch.setattr(
            EmrCollector,
            "block_public_access",
            lambda self: {"BlockPublicSecurityGroupRules": True},
        )

    return install


def by_id(result: Any) -> dict[str, Any]:
    return {r.id: r for r in result.resources}


def test_public(session: AccountSession, clusters: Any) -> None:
    clusters(
        [
            cluster("pub", "ec2-1-2-3-4.compute-1.amazonaws.com"),
            cluster("priv", "ip-10-0-0-1.ec2.internal"),
        ]
    )
    result, status = run_check(Public(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res["pub"].compliant and res["priv"].compliant
    assert result.evidence["block_public_access"] == {"BlockPublicSecurityGroupRules": True}


def test_public_clean(session: AccountSession, clusters: Any) -> None:
    clusters([cluster("priv", "ip-10-0-0-1.ec2.internal")])
    _, status = run_check(Public(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_encryption(session: AccountSession, clusters: Any) -> None:
    sse_s3 = json.loads(json.dumps(FULL))
    sse_s3["EncryptionConfiguration"]["AtRestEncryptionConfiguration"][
        "S3EncryptionConfiguration"
    ] = {"EncryptionMode": "SSE-S3"}
    clusters(
        [
            cluster("none"),
            cluster("full", secconf="full"),
            cluster("s3", secconf="sse-s3"),
            cluster("rest-only", secconf="rest"),
        ],
        {
            "full": FULL,
            "sse-s3": sse_s3,
            "rest": {
                "EncryptionConfiguration": {
                    **FULL["EncryptionConfiguration"],
                    "EnableInTransitEncryption": False,
                }
            },
        },
    )
    result, status = run_check(Encryption(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert res["none"].details["rating_condition"] == "No encryption present"
    assert res["full"].compliant
    assert res["s3"].details["rating_condition"] == "Encryption present, not using CMK"
    assert not res["rest-only"].compliant and "in-transit" in res["rest-only"].reason.lower()


def test_encryption_clean(session: AccountSession, clusters: Any) -> None:
    clusters([cluster("full", secconf="full")], {"full": FULL})
    _, status = run_check(Encryption(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_moto_listing(session: AccountSession, aws: None) -> None:
    emr = boto3.client("emr", region_name=REGION)
    emr.run_job_flow(
        Name="j",
        ReleaseLabel="emr-6.0.0",
        JobFlowRole="r",
        ServiceRole="s",
        Instances={
            "MasterInstanceType": "m5.xlarge",
            "InstanceCount": 1,
            "KeepJobFlowAliveWhenNoSteps": True,
        },
    )
    result, _ = run_check(Encryption(), session, REGION)
    assert len(result.resources) == 1


@pytest.mark.parametrize("check", [Public, Encryption])
def test_none_and_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch, aws: None
) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, EmrCollector, "clusters", "emr")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR
