"""EKS-01..EKS-06. moto lacks DescribeClusterVersions; it is stubbed."""

from __future__ import annotations

import json
from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.eks.checks.cluster_api_endpoint_publicly_accessible import (
    ClusterApiEndpointPubliclyAccessible as Endpoint,
)
from awsccr.services.eks.checks.eks_secrets_not_encrypted_using_cmks import (
    EksSecretsNotEncryptedUsingCmks as Secrets,
)
from awsccr.services.eks.checks.eks_security_group_overly_permissive import (
    EksSecurityGroupOverlyPermissive as OpenSg,
)
from awsccr.services.eks.checks.k8s_cluster_logging_disabled import (
    K8sClusterLoggingDisabled as Logging,
)
from awsccr.services.eks.checks.node_group_iam_policies_too_permissive import (
    NodeGroupIamPoliciesTooPermissive as NodeRole,
)
from awsccr.services.eks.checks.outdated_kubernetes_version_in_use import (
    OutdatedKubernetesVersionInUse as Version,
)
from awsccr.services.eks.collector import EksCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
ALL_CHECKS = [Endpoint, OpenSg, Version, Logging, NodeRole, Secrets]
TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "eks.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


@pytest.fixture
def eks(aws: None) -> Any:
    return boto3.client("eks", region_name=REGION)


@pytest.fixture
def ec2(aws: None) -> Any:
    return boto3.client("ec2", region_name=REGION)


@pytest.fixture
def iam(aws: None) -> Any:
    return boto3.client("iam", region_name=REGION)


def role(iam: Any, name: str, doc: dict[str, Any] | None = None) -> str:
    arn: str = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(TRUST))["Role"][
        "Arn"
    ]
    if doc:
        iam.put_role_policy(RoleName=name, PolicyName="p", PolicyDocument=json.dumps(doc))
    return arn


def cluster(
    eks: Any, iam: Any, ec2: Any, name: str, sgs: list[str] | None = None, **kw: Any
) -> None:
    subnets = [s["SubnetId"] for s in ec2.describe_subnets()["Subnets"]][:2]
    vpc = {"subnetIds": subnets, **({"securityGroupIds": sgs} if sgs else {}), **kw.pop("vpc", {})}
    eks.create_cluster(name=name, roleArn=role(iam, f"{name}-role"), resourcesVpcConfig=vpc, **kw)


def by_name(result: Any) -> dict[str, Any]:
    return {r.name: r for r in result.resources}


def test_endpoint(session: AccountSession, eks: Any, iam: Any, ec2: Any) -> None:
    cluster(eks, iam, ec2, "open")
    cluster(
        eks,
        iam,
        ec2,
        "cidr",
        vpc={"endpointPublicAccess": True, "publicAccessCidrs": ["203.0.113.0/24"]},
    )
    cluster(
        eks, iam, ec2, "private", vpc={"endpointPublicAccess": False, "endpointPrivateAccess": True}
    )
    result, status = run_check(Endpoint(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["open"].details["rating_condition"] == "No access restrictions"
    assert not res["cidr"].compliant and "IAM" in res["cidr"].details["rating_condition"]
    assert res["private"].compliant


def test_endpoint_clean(session: AccountSession, eks: Any, iam: Any, ec2: Any) -> None:
    cluster(
        eks, iam, ec2, "private", vpc={"endpointPublicAccess": False, "endpointPrivateAccess": True}
    )
    _, status = run_check(Endpoint(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def sg(ec2: Any, name: str, cidr: str) -> str:
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    gid: str = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=gid,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": cidr}]}
        ],
    )
    return gid


def test_security_groups(session: AccountSession, eks: Any, iam: Any, ec2: Any) -> None:
    cluster(eks, iam, ec2, "open", sgs=[sg(ec2, "eks-open", "0.0.0.0/0")])
    cluster(eks, iam, ec2, "closed", sgs=[sg(ec2, "eks-closed", "10.0.0.0/8")])
    result, status = run_check(OpenSg(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["open"].compliant and res["closed"].compliant


def test_security_groups_clean(session: AccountSession, eks: Any, iam: Any, ec2: Any) -> None:
    cluster(eks, iam, ec2, "closed", sgs=[sg(ec2, "eks-closed", "10.0.0.0/8")])
    _, status = run_check(OpenSg(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_version(
    session: AccountSession, eks: Any, iam: Any, ec2: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster(eks, iam, ec2, "old", version="1.27")
    cluster(eks, iam, ec2, "new", version="1.33")
    statuses = {"1.27": "EXTENDED_SUPPORT", "1.33": "STANDARD_SUPPORT"}
    monkeypatch.setattr(
        EksCollector, "version_status", lambda self, v: {"versionStatus": statuses[v]}
    )
    result, status = run_check(Version(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["old"].compliant and "extended support" in res["old"].reason
    assert res["new"].compliant


def test_version_clean(
    session: AccountSession, eks: Any, iam: Any, ec2: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster(eks, iam, ec2, "new", version="1.33")
    monkeypatch.setattr(
        EksCollector, "version_status", lambda self, v: {"versionStatus": "STANDARD_SUPPORT"}
    )
    _, status = run_check(Version(), session, REGION)
    assert status is Status.NOT_VULNERABLE


ALL_LOGS = {
    "clusterLogging": [
        {
            "types": ["api", "audit", "authenticator", "controllerManager", "scheduler"],
            "enabled": True,
        }
    ]
}


def test_logging(session: AccountSession, eks: Any, iam: Any, ec2: Any) -> None:
    cluster(eks, iam, ec2, "full", logging=ALL_LOGS)
    cluster(
        eks, iam, ec2, "partial", logging={"clusterLogging": [{"types": ["api"], "enabled": True}]}
    )
    result, status = run_check(Logging(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["full"].compliant
    assert "audit" in res["partial"].details["missing_log_types"]


def test_logging_clean(session: AccountSession, eks: Any, iam: Any, ec2: Any) -> None:
    cluster(eks, iam, ec2, "full", logging=ALL_LOGS)
    _, status = run_check(Logging(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_node_role(session: AccountSession, eks: Any, iam: Any, ec2: Any) -> None:
    cluster(eks, iam, ec2, "c1")
    subnets = [s["SubnetId"] for s in ec2.describe_subnets()["Subnets"]][:1]
    admin = role(
        iam,
        "node-admin",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
        },
    )
    tidy = role(
        iam,
        "node-tidy",
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "ec2:DescribeInstances", "Resource": "*"}],
        },
    )
    eks.create_nodegroup(
        clusterName="c1", nodegroupName="ng-admin", nodeRole=admin, subnets=subnets
    )
    eks.create_nodegroup(clusterName="c1", nodegroupName="ng-tidy", nodeRole=tidy, subnets=subnets)
    result, status = run_check(NodeRole(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["c1/ng-admin"].compliant and res["c1/ng-tidy"].compliant


def test_node_role_none(session: AccountSession, eks: Any, iam: Any, ec2: Any) -> None:
    cluster(eks, iam, ec2, "c1")
    _, status = run_check(NodeRole(), session, REGION)
    assert status is Status.NOT_APPLICABLE


def test_secrets(session: AccountSession, eks: Any, iam: Any, ec2: Any) -> None:
    key = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    cluster(
        eks,
        iam,
        ec2,
        "enc",
        encryptionConfig=[{"resources": ["secrets"], "provider": {"keyArn": key}}],
    )
    cluster(eks, iam, ec2, "plain")
    result, status = run_check(Secrets(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["enc"].compliant and not res["plain"].compliant


def test_secrets_clean(session: AccountSession, eks: Any, iam: Any, ec2: Any) -> None:
    key = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    cluster(
        eks,
        iam,
        ec2,
        "enc",
        encryptionConfig=[{"resources": ["secrets"], "provider": {"keyArn": key}}],
    )
    _, status = run_check(Secrets(), session, REGION)
    assert status is Status.NOT_VULNERABLE


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_no_clusters(session: AccountSession, check: type) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_access_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    deny(monkeypatch, EksCollector, "cluster_names", "eks")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR
