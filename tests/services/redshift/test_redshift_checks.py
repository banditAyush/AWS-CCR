"""REDSHIFT-01..07 against moto."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.redshift.checks.attached_security_group_allows_unrestricted_traffic import (
    AttachedSecurityGroupAllowsUnrestrictedTraffic as OpenSg,
)
from awsccr.services.redshift.checks.audit_logging_disabled import AuditLoggingDisabled as Audit
from awsccr.services.redshift.checks.cluster_database_encryption import (
    ClusterDatabaseEncryption as Encryption,
)
from awsccr.services.redshift.checks.cluster_publicly_accessible import (
    ClusterPubliclyAccessible as Public,
)
from awsccr.services.redshift.checks.parameter_groups_not_enforcing_ssl import (
    ParameterGroupsNotEnforcingSsl as Ssl,
)
from awsccr.services.redshift.checks.user_activity_logging_disabled import (
    UserActivityLoggingDisabled as UserActivity,
)
from awsccr.services.redshift.checks.version_upgrade_disabled import (
    VersionUpgradeDisabled as Upgrade,
)
from awsccr.services.redshift.collector import RedshiftCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
ALL_CHECKS = [Encryption, Public, OpenSg, Ssl, UserActivity, Audit, Upgrade]


@pytest.fixture
def rs(aws: None) -> Any:
    return boto3.client("redshift", region_name=REGION)


def cluster(rs: Any, name: str, **kw: Any) -> None:
    rs.create_cluster(
        ClusterIdentifier=name,
        NodeType="dc2.large",
        MasterUsername="admin1",
        MasterUserPassword="Passw0rd1x",  # pragma: allowlist secret
        **kw,
    )


def by_name(result: Any) -> dict[str, Any]:
    return {r.name: r for r in result.resources}


def sg(name: str, cidr: str) -> str:
    ec2 = boto3.client("ec2", region_name=REGION)
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    gid: str = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=gid,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 5439, "ToPort": 5439, "IpRanges": [{"CidrIp": cidr}]}
        ],
    )
    return gid


def test_encryption(session: AccountSession, rs: Any) -> None:
    key = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    cluster(rs, "plain")
    cluster(rs, "cmk", Encrypted=True, KmsKeyId=key)
    result, status = run_check(Encryption(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["plain"].details["rating_condition"] == "No encryption present"
    assert res["cmk"].compliant


def test_encryption_clean(session: AccountSession, rs: Any) -> None:
    key = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    cluster(rs, "cmk", Encrypted=True, KmsKeyId=key)
    _, status = run_check(Encryption(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_public_and_security_groups(session: AccountSession, rs: Any) -> None:
    cluster(
        rs, "public-open", PubliclyAccessible=True, VpcSecurityGroupIds=[sg("rs-open", "0.0.0.0/0")]
    )
    cluster(
        rs, "private", PubliclyAccessible=False, VpcSecurityGroupIds=[sg("rs-closed", "10.0.0.0/8")]
    )
    pub, pub_status = run_check(Public(), session, REGION)
    sgs, sg_status = run_check(OpenSg(), session, REGION)
    assert pub_status is Status.VULNERABLE and sg_status is Status.VULNERABLE
    p, s = by_name(pub), by_name(sgs)
    assert not p["public-open"].compliant and "0.0.0.0/0" in p["public-open"].reason
    assert p["private"].compliant and "No public endpoint" in p["private"].reason
    assert not s["public-open"].compliant and s["private"].compliant


def test_public_clean(session: AccountSession, rs: Any) -> None:
    cluster(rs, "private", PubliclyAccessible=False)
    _, status = run_check(Public(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def params(rs: Any, name: str, **values: str) -> str:
    rs.create_cluster_parameter_group(
        ParameterGroupName=name, ParameterGroupFamily="redshift-1.0", Description=name
    )
    return name


def test_ssl_and_user_activity(
    session: AccountSession, rs: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster(rs, "strict", ClusterParameterGroupName=params(rs, "strict-pg"))
    cluster(rs, "loose", ClusterParameterGroupName=params(rs, "loose-pg"))
    values = {
        "strict-pg": {"require_ssl": "true", "enable_user_activity_logging": "true"},
        "loose-pg": {"require_ssl": "false"},
    }
    monkeypatch.setattr(RedshiftCollector, "parameters", lambda self, g: values[g])
    monkeypatch.setattr(
        RedshiftCollector,
        "logging_status",
        lambda self, c: {"LoggingEnabled": c == "strict", "LogDestinationType": "s3"},
    )
    ssl, s_status = run_check(Ssl(), session, REGION)
    ua, u_status = run_check(UserActivity(), session, REGION)
    audit, a_status = run_check(Audit(), session, REGION)
    assert s_status is u_status is a_status is Status.VULNERABLE
    assert by_name(ssl)["strict"].compliant and not by_name(ssl)["loose"].compliant
    assert by_name(ua)["strict"].compliant and not by_name(ua)["loose"].compliant
    assert by_name(audit)["strict"].compliant and not by_name(audit)["loose"].compliant


def test_audit_logging_default_off(session: AccountSession, rs: Any) -> None:
    cluster(rs, "c1")
    _, status = run_check(Audit(), session, REGION)
    assert status is Status.VULNERABLE


def test_version_upgrade(session: AccountSession, rs: Any) -> None:
    cluster(rs, "auto")
    cluster(rs, "pinned", AllowVersionUpgrade=False)
    result, status = run_check(Upgrade(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["auto"].compliant and not res["pinned"].compliant


def test_version_upgrade_clean(session: AccountSession, rs: Any) -> None:
    cluster(rs, "auto")
    _, status = run_check(Upgrade(), session, REGION)
    assert status is Status.NOT_VULNERABLE


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_no_clusters_and_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch, aws: None
) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, RedshiftCollector, "clusters", "redshift")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR
