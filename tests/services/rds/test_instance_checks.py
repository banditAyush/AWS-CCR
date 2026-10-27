"""RDS instance checks: RDS-01, 02, 06, 08, 11, 12, 13, 14."""

from __future__ import annotations

from typing import Any

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.rds.checks.iam_database_authentication_disabled import (
    IamDatabaseAuthenticationDisabled as IamAuth,
)
from awsccr.services.rds.checks.rds_auto_minor_version_upgrade_disabled import (
    RdsAutoMinorVersionUpgradeDisabled as MinorUpgrade,
)
from awsccr.services.rds.checks.rds_instance_deletion_protection_disabled import (
    RdsInstanceDeletionProtectionDisabled as DeletionProtection,
)
from awsccr.services.rds.checks.rds_instance_in_public_subnet import (
    RdsInstanceInPublicSubnet as PublicSubnet,
)
from awsccr.services.rds.checks.rds_instance_publicly_accessible import (
    RdsInstancePubliclyAccessible as Public,
)
from awsccr.services.rds.checks.rds_instances_are_using_default_ports import (
    RdsInstancesAreUsingDefaultPorts as DefaultPorts,
)
from awsccr.services.rds.checks.rds_log_exports_disabled import RdsLogExportsDisabled as Logs
from awsccr.services.rds.checks.rds_sg_allowing_unrestricted_access import (
    RdsSgAllowingUnrestrictedAccess as OpenSg,
)
from tests.helpers import run_check
from tests.services.rds.conftest import REGION, cluster, db


def by_name(result: Any) -> dict[str, Any]:
    return {r.name: r for r in result.resources}


def test_publicly_accessible(session: AccountSession, rds: Any) -> None:
    db(rds, "pub", PubliclyAccessible=True)
    db(rds, "priv", PubliclyAccessible=False)
    result, status = run_check(Public(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["pub"].compliant and res["priv"].compliant
    assert res["pub"].arn.endswith(":db:pub") and res["pub"].region == REGION


def test_publicly_accessible_clean(session: AccountSession, rds: Any) -> None:
    db(rds, "priv", PubliclyAccessible=False)
    _, status = run_check(Public(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def sg(ec2: Any, name: str, cidr: str | None) -> str:
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    gid: str = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
    if cidr:
        ec2.authorize_security_group_ingress(
            GroupId=gid,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 5432,
                    "ToPort": 5432,
                    "IpRanges": [{"CidrIp": cidr}],
                }
            ],
        )
    return gid


def test_open_security_group(session: AccountSession, rds: Any, ec2: Any) -> None:
    db(rds, "open", VpcSecurityGroupIds=[sg(ec2, "db-open", "0.0.0.0/0")])
    db(rds, "closed", VpcSecurityGroupIds=[sg(ec2, "db-closed", "10.0.0.0/8")])
    result, status = run_check(OpenSg(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["open"].compliant and "0.0.0.0/0" in res["open"].reason
    assert res["closed"].compliant


def test_open_security_group_clean(session: AccountSession, rds: Any, ec2: Any) -> None:
    db(rds, "closed", VpcSecurityGroupIds=[sg(ec2, "db-closed", "10.0.0.0/8")])
    _, status = run_check(OpenSg(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_deletion_protection_skips_cluster_members(session: AccountSession, rds: Any) -> None:
    db(rds, "unprotected")
    db(rds, "protected", DeletionProtection=True)
    cluster(rds, "cl")
    db(rds, "member", engine="aurora-postgresql", DBClusterIdentifier="cl")
    result, status = run_check(DeletionProtection(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["unprotected"].compliant and res["protected"].compliant
    assert "member" not in res


def test_deletion_protection_clean(session: AccountSession, rds: Any) -> None:
    db(rds, "protected", DeletionProtection=True)
    _, status = run_check(DeletionProtection(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_minor_version_upgrade(session: AccountSession, rds: Any) -> None:
    db(rds, "auto")
    db(rds, "manual", AutoMinorVersionUpgrade=False)
    result, status = run_check(MinorUpgrade(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["auto"].compliant and not res["manual"].compliant


def test_minor_version_upgrade_clean(session: AccountSession, rds: Any) -> None:
    db(rds, "auto")
    _, status = run_check(MinorUpgrade(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def make_public_route(ec2: Any) -> None:
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    main = ec2.describe_route_tables(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc]},
            {"Name": "association.main", "Values": ["true"]},
        ]
    )["RouteTables"][0]["RouteTableId"]
    ec2.create_route(RouteTableId=main, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)


def subnet_group(rds: Any, ec2: Any, name: str) -> str:
    subnets = [s["SubnetId"] for s in ec2.describe_subnets()["Subnets"]][:2]
    rds.create_db_subnet_group(
        DBSubnetGroupName=name, DBSubnetGroupDescription=name, SubnetIds=subnets
    )
    return name


def test_public_subnet(session: AccountSession, rds: Any, ec2: Any) -> None:
    make_public_route(ec2)
    db(rds, "in-public", DBSubnetGroupName=subnet_group(rds, ec2, "grp"))
    result, status = run_check(PublicSubnet(), session, REGION)
    assert status is Status.VULNERABLE
    inst = by_name(result)["in-public"]
    assert not inst.compliant
    assert all("0.0.0.0/0 -> igw-" in r[0] for r in inst.details["public_subnets"].values())


def test_private_subnet(session: AccountSession, rds: Any, ec2: Any) -> None:
    db(rds, "in-private", DBSubnetGroupName=subnet_group(rds, ec2, "grp"))
    _, status = run_check(PublicSubnet(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_iam_auth_supported_engines_only(session: AccountSession, rds: Any) -> None:
    db(rds, "pg-off")
    db(rds, "pg-on", EnableIAMDatabaseAuthentication=True)
    db(rds, "ora", engine="oracle-ee", LicenseModel="bring-your-own-license")
    result, status = run_check(IamAuth(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["pg-off"].compliant and res["pg-on"].compliant and "ora" not in res
    assert any("ora" in n for n in result.notes)


def test_iam_auth_clean(session: AccountSession, rds: Any) -> None:
    db(rds, "pg-on", EnableIAMDatabaseAuthentication=True)
    _, status = run_check(IamAuth(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_log_exports(session: AccountSession, rds: Any) -> None:
    db(rds, "quiet")
    db(rds, "loud", EnableCloudwatchLogsExports=["postgresql"])
    cluster(rds, "cl")
    result, status = run_check(Logs(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["quiet"].compliant and res["loud"].compliant
    assert res["cl"].resource_type == "rds-cluster" and not res["cl"].compliant


def test_log_exports_clean(session: AccountSession, rds: Any) -> None:
    db(rds, "loud", EnableCloudwatchLogsExports=["postgresql"])
    _, status = run_check(Logs(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_default_ports(session: AccountSession, rds: Any) -> None:
    db(rds, "default-pg")
    db(rds, "custom-pg", Port=6543)
    db(rds, "default-mysql", engine="mysql")
    result, status = run_check(DefaultPorts(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert not res["default-pg"].compliant and not res["default-mysql"].compliant
    assert res["custom-pg"].compliant


def test_default_ports_clean(session: AccountSession, rds: Any) -> None:
    db(rds, "custom-pg", Port=6543)
    _, status = run_check(DefaultPorts(), session, REGION)
    assert status is Status.NOT_VULNERABLE
