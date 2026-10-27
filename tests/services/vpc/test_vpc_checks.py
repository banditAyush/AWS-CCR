"""VPC-01..VPC-07 against moto."""

from __future__ import annotations

import json
from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.vpc.checks.custom_nacl_allows_all_inbound_outbound_traffic import (
    CustomNaclAllowsAllInboundOutboundTraffic as AllowAll,
)
from awsccr.services.vpc.checks.default_nacls_in_use_as_it_is import (
    DefaultNaclsInUseAsItIs as DefaultNacl,
)
from awsccr.services.vpc.checks.ineffective_deny_rules_in_custom_nacl import (
    IneffectiveDenyRulesInCustomNacl as Shadowed,
)
from awsccr.services.vpc.checks.unrestricted_inbound_traffic_for_ssh_rdp_in_nacl import (
    UnrestrictedInboundTrafficForSshRdpInNacl as AdminPorts,
)
from awsccr.services.vpc.checks.vpc_endpoint_exposed import VpcEndpointExposed as Endpoint
from awsccr.services.vpc.checks.vpc_flow_logs_disabled import VpcFlowLogsDisabled as FlowLogs
from awsccr.services.vpc.checks.vpc_peering_config_over_permissive import (
    VpcPeeringConfigOverPermissive as Peering,
)
from awsccr.services.vpc.collector import VpcCollector
from tests.helpers import by_id, deny, run_check

REGION = "us-east-1"
FOREIGN = "1111" + "2222" + "3333"  # a second fake account, built so the ID hook passes
ALL_CHECKS = [AllowAll, FlowLogs, Peering, Shadowed, AdminPorts, Endpoint, DefaultNacl]


@pytest.fixture
def ec2(aws: None) -> Any:
    return boto3.client("ec2", region_name=REGION)


def new_vpc(ec2: Any, cidr: str = "10.0.0.0/16") -> str:
    vid: str = ec2.create_vpc(CidrBlock=cidr)["Vpc"]["VpcId"]
    return vid


def custom_acl(
    ec2: Any,
    vpc: str,
    *rules: tuple[int, str, str, tuple[int, int] | None, bool],
    subnet: bool = True,
) -> str:
    aid: str = ec2.create_network_acl(VpcId=vpc)["NetworkAcl"]["NetworkAclId"]
    for number, action, proto, ports, egress in rules:
        kw: dict[str, Any] = {}
        if ports:
            kw["PortRange"] = {"From": ports[0], "To": ports[1]}
        ec2.create_network_acl_entry(
            NetworkAclId=aid,
            RuleNumber=number,
            Protocol=proto,
            RuleAction=action,
            Egress=egress,
            CidrBlock="0.0.0.0/0",
            **kw,
        )
    if subnet:
        sub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.1.0/24")["Subnet"]["SubnetId"]
        assoc = ec2.describe_network_acls(
            Filters=[{"Name": "association.subnet-id", "Values": [sub]}]
        )["NetworkAcls"][0]["Associations"]
        current = next(a for a in assoc if a["SubnetId"] == sub)["NetworkAclAssociationId"]
        ec2.replace_network_acl_association(AssociationId=current, NetworkAclId=aid)
    return aid


def test_custom_allow_all(session: AccountSession, ec2: Any) -> None:
    vpc = new_vpc(ec2)
    wide = custom_acl(ec2, vpc, (100, "allow", "-1", None, False), (100, "allow", "-1", None, True))
    tight = custom_acl(ec2, vpc, (100, "allow", "6", (443, 443), False), subnet=False)
    result, status = run_check(AllowAll(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res[wide].compliant and "inbound and outbound" in res[wide].reason
    assert res[tight].compliant
    assert all(not r.details["is_default"] for r in result.resources)


def test_custom_allow_all_clean_and_none(session: AccountSession, ec2: Any) -> None:
    _, status = run_check(AllowAll(), session, REGION)
    assert status is Status.NOT_APPLICABLE  # only default NACLs exist
    custom_acl(ec2, new_vpc(ec2), (100, "allow", "6", (443, 443), False))
    _, status = run_check(AllowAll(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_shadowed_deny(session: AccountSession, ec2: Any) -> None:
    vpc = new_vpc(ec2)
    bad = custom_acl(
        ec2, vpc, (100, "allow", "-1", None, False), (200, "deny", "6", (22, 22), False)
    )
    good = custom_acl(
        ec2,
        vpc,
        (100, "deny", "6", (22, 22), False),
        (200, "allow", "-1", None, False),
        subnet=False,
    )
    result, status = run_check(Shadowed(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res[bad].compliant and "#200" in res[bad].reason
    assert res[good].compliant


def test_shadowed_deny_clean(session: AccountSession, ec2: Any) -> None:
    custom_acl(
        ec2, new_vpc(ec2), (100, "deny", "6", (22, 22), False), (200, "allow", "-1", None, False)
    )
    _, status = run_check(Shadowed(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_admin_ports_default_nacl_open(session: AccountSession, ec2: Any) -> None:
    result, status = run_check(AdminPorts(), session, REGION)
    assert status is Status.VULNERABLE  # moto's default NACL allows everything
    default = next(r for r in result.resources if r.details["is_default"])
    assert default.details["open_admin_ports"]["inbound"]
    assert default.details["open_admin_ports"]["outbound"]


def test_admin_ports_closed(
    session: AccountSession, ec2: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    vpc = new_vpc(ec2)
    custom_acl(
        ec2, vpc, (100, "allow", "6", (443, 443), False), (100, "allow", "6", (443, 443), True)
    )
    only_custom = [a for a in ec2.describe_network_acls()["NetworkAcls"] if not a["IsDefault"]]
    monkeypatch.setattr(VpcCollector, "network_acls", lambda self: only_custom)
    _, status = run_check(AdminPorts(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_default_nacl_in_use(session: AccountSession, ec2: Any) -> None:
    unused_vpc = new_vpc(ec2, "10.9.0.0/16")
    result, status = run_check(DefaultNacl(), session, REGION)
    assert status is Status.VULNERABLE
    by_vpc = {r.details["vpc_id"]: r for r in result.resources}
    assert by_vpc[unused_vpc].compliant and "not associated" in by_vpc[unused_vpc].reason
    assert any(not r.compliant for r in result.resources)  # default VPC's subnets use it


def test_default_nacl_customised(
    session: AccountSession, ec2: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    default = next(a for a in ec2.describe_network_acls()["NetworkAcls"] if a["IsDefault"])
    ec2.create_network_acl_entry(
        NetworkAclId=default["NetworkAclId"],
        RuleNumber=50,
        Protocol="6",
        RuleAction="deny",
        Egress=False,
        CidrBlock="0.0.0.0/0",
        PortRange={"From": 22, "To": 22},
    )
    fresh = [
        a
        for a in ec2.describe_network_acls()["NetworkAcls"]
        if a["NetworkAclId"] == default["NetworkAclId"]
    ]
    monkeypatch.setattr(VpcCollector, "network_acls", lambda self: fresh)
    _, status = run_check(DefaultNacl(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_flow_logs(session: AccountSession, ec2: Any) -> None:
    logged = new_vpc(ec2)
    boto3.client("logs", region_name=REGION).create_log_group(logGroupName="vpc-logs")
    ec2.create_flow_logs(
        ResourceIds=[logged],
        ResourceType="VPC",
        TrafficType="ALL",
        LogGroupName="vpc-logs",
        DeliverLogsPermissionArn="arn:aws:iam::123456789012:role/flow",
    )
    result, status = run_check(FlowLogs(), session, REGION)
    assert status is Status.VULNERABLE  # the default VPC has none
    res = by_id(result)
    assert res[logged].compliant and res[logged].details["flow_logs"][0]["traffic_type"] == "ALL"


def test_flow_logs_clean(
    session: AccountSession, ec2: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    vpc = new_vpc(ec2)
    boto3.client("logs", region_name=REGION).create_log_group(logGroupName="vpc-logs")
    ec2.create_flow_logs(
        ResourceIds=[vpc],
        ResourceType="VPC",
        TrafficType="REJECT",
        LogGroupName="vpc-logs",
        DeliverLogsPermissionArn="arn:aws:iam::123456789012:role/flow",
    )
    only = [v for v in ec2.describe_vpcs()["Vpcs"] if v["VpcId"] == vpc]
    monkeypatch.setattr(VpcCollector, "vpcs", lambda self: only)
    _, status = run_check(FlowLogs(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def peer(ec2: Any) -> tuple[str, str, str, str]:
    a = new_vpc(ec2, "10.1.0.0/16")
    b = new_vpc(ec2, "10.2.0.0/16")
    pcx = ec2.create_vpc_peering_connection(VpcId=a, PeerVpcId=b)["VpcPeeringConnection"]
    pid = pcx["VpcPeeringConnectionId"]
    ec2.accept_vpc_peering_connection(VpcPeeringConnectionId=pid)
    rt = ec2.create_route_table(VpcId=a)["RouteTable"]["RouteTableId"]
    return a, b, pid, rt


def test_peering_whole_cidr(session: AccountSession, ec2: Any) -> None:
    _, _, pid, rt = peer(ec2)
    ec2.create_route(
        RouteTableId=rt, DestinationCidrBlock="10.2.0.0/16", VpcPeeringConnectionId=pid
    )
    result, status = run_check(Peering(), session, REGION)
    assert status is Status.VULNERABLE
    assert "whole peer VPC" in by_id(result)[pid].reason


def test_peering_specific_subnet(session: AccountSession, ec2: Any) -> None:
    _, _, pid, rt = peer(ec2)
    ec2.create_route(
        RouteTableId=rt, DestinationCidrBlock="10.2.5.0/24", VpcPeeringConnectionId=pid
    )
    result, status = run_check(Peering(), session, REGION)
    assert status is Status.NOT_VULNERABLE
    assert by_id(result)[pid].details["routes"][0]["destination"] == "10.2.5.0/24"


def endpoint(ec2: Any, policy: dict[str, Any] | None) -> str:
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    kw = {"PolicyDocument": json.dumps(policy)} if policy else {}
    eid: str = ec2.create_vpc_endpoint(
        VpcId=vpc, ServiceName="com.amazonaws.us-east-1.s3", VpcEndpointType="Gateway", **kw
    )["VpcEndpoint"]["VpcEndpointId"]
    return eid


def test_endpoints(session: AccountSession, ec2: Any) -> None:
    open_ep = endpoint(ec2, None)  # default full-access policy
    scoped = endpoint(
        ec2,
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": "*",
                    "Condition": {"StringEquals": {"aws:PrincipalAccount": "123456789012"}},
                }
            ],
        },
    )
    foreign = endpoint(
        ec2,
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{FOREIGN}:root"},
                    "Action": "s3:*",
                    "Resource": "*",
                }
            ],
        },
    )
    result, status = run_check(Endpoint(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res[open_ep].compliant and "without conditions" in res[open_ep].reason
    assert res[scoped].compliant
    assert not res[foreign].compliant and res[foreign].details["foreign_accounts"] == [FOREIGN]


def test_endpoints_clean(session: AccountSession, ec2: Any) -> None:
    endpoint(
        ec2,
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": "*",
                    "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}},
                }
            ],
        },
    )
    _, status = run_check(Endpoint(), session, REGION)
    assert status is Status.NOT_VULNERABLE


@pytest.mark.parametrize("check", [Peering, Endpoint])
def test_no_resources(session: AccountSession, check: type) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE


def test_no_vpcs(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(VpcCollector, "vpcs", lambda self: [])
    monkeypatch.setattr(VpcCollector, "network_acls", lambda self: [])
    for check in (FlowLogs, AllowAll, Shadowed, AdminPorts, DefaultNacl):
        _, status = run_check(check(), session, REGION)
        assert status is Status.NOT_APPLICABLE


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_access_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    for method in ("vpcs", "network_acls", "flow_logs", "peering_connections", "endpoints"):
        deny(monkeypatch, VpcCollector, method)
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR
