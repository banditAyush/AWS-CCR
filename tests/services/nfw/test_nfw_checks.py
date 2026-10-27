"""NFW-01 firewall coverage per VPC and NFW-02 deletion protection."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.nfw.checks.deletion_protection_not_enabled import (
    DeletionProtectionNotEnabled,
)
from awsccr.services.nfw.checks.network_firewall_not_enabled import NetworkFirewallNotEnabled
from awsccr.services.nfw.collector import NetworkFirewallCollector
from awsccr.services.vpc.collector import VpcCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
POLICY = "arn:aws:network-firewall:us-east-1:123456789012:firewall-policy/p"


@pytest.fixture
def nfw(aws: None, monkeypatch: pytest.MonkeyPatch) -> Any:
    # moto does not implement ListVpcEndpointAssociations.
    monkeypatch.setattr(NetworkFirewallCollector, "vpc_endpoint_association_arns", lambda self: [])
    return boto3.client("network-firewall", region_name=REGION)


def vpc(name: str) -> str:
    ec2 = boto3.client("ec2", region_name=REGION)
    vid: str = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    ec2.create_tags(Resources=[vid], Tags=[{"Key": "Name", "Value": name}])
    return vid


def firewall(nfw: Any, name: str, vpc_id: str, protect: bool) -> str:
    arn: str = nfw.create_firewall(
        FirewallName=name,
        FirewallPolicyArn=POLICY,
        VpcId=vpc_id,
        SubnetMappings=[{"SubnetId": "subnet-1"}],
        DeleteProtection=protect,
    )["Firewall"]["FirewallArn"]
    return arn


def test_vpc_coverage(session: AccountSession, nfw: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    covered = vpc("covered")
    bare = vpc("bare")
    assoc = vpc("assoc")
    fw = firewall(nfw, "fw1", covered, True)
    monkeypatch.setattr(
        NetworkFirewallCollector, "vpc_endpoint_association_arns", lambda self: ["vea-1"]
    )
    monkeypatch.setattr(
        NetworkFirewallCollector,
        "vpc_endpoint_association",
        lambda self, arn: {"VpcId": assoc, "FirewallArn": fw},
    )
    result, status = run_check(NetworkFirewallNotEnabled(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.id: r for r in result.resources}
    assert res[covered].compliant and "fw1" in res[covered].reason
    assert res[assoc].compliant
    assert not res[bare].compliant and res[bare].name == f"bare ({bare})"
    # The default VPC is evaluated too.
    assert any(r.details["is_default"] for r in result.resources)


def test_transit_gateway_firewall_mentioned(
    session: AccountSession, nfw: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    vpc("x")
    monkeypatch.setattr(
        NetworkFirewallCollector,
        "firewall_list",
        lambda self: [{"FirewallArn": "arn:fw/tgw", "FirewallName": "tgw-fw"}],
    )
    monkeypatch.setattr(
        NetworkFirewallCollector, "firewall", lambda self, a: {"TransitGatewayId": "tgw-1"}
    )
    result, status = run_check(NetworkFirewallNotEnabled(), session, REGION)
    assert status is Status.VULNERABLE
    assert all("tgw-fw" in r.reason for r in result.resources)


def test_vpc_coverage_clean(
    session: AccountSession, nfw: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    only = vpc("only")
    monkeypatch.setattr(VpcCollector, "vpcs", lambda self: [{"VpcId": only}])
    firewall(nfw, "fw1", only, True)
    _, status = run_check(NetworkFirewallNotEnabled(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_vpc_coverage_no_vpcs_and_errors(
    session: AccountSession, nfw: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(VpcCollector, "vpcs", lambda self: [])
    _, status = run_check(NetworkFirewallNotEnabled(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    monkeypatch.setattr(VpcCollector, "vpcs", lambda self: [{"VpcId": "vpc-1"}])
    deny(monkeypatch, NetworkFirewallCollector, "firewall_list", "network-firewall")
    _, status = run_check(NetworkFirewallNotEnabled(), session, REGION)
    assert status is Status.ERROR


def test_firewall_describe_denied_keeps_vpc_flagged(
    session: AccountSession, nfw: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    only = vpc("only")
    monkeypatch.setattr(VpcCollector, "vpcs", lambda self: [{"VpcId": only}])
    firewall(nfw, "fw1", only, True)
    deny(monkeypatch, NetworkFirewallCollector, "firewall", "network-firewall")
    result, status = run_check(NetworkFirewallNotEnabled(), session, REGION)
    assert result.errors and status is Status.VULNERABLE


def test_deletion_protection(session: AccountSession, nfw: Any) -> None:
    v = vpc("v")
    on = firewall(nfw, "on", v, True)
    off = firewall(nfw, "off", v, False)
    result, status = run_check(DeletionProtectionNotEnabled(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.id: r for r in result.resources}
    assert res[on].compliant and res[on].name == "on"
    assert not res[off].compliant and "disabled" in res[off].reason


def test_deletion_protection_clean(session: AccountSession, nfw: Any) -> None:
    firewall(nfw, "on", vpc("v"), True)
    _, status = run_check(DeletionProtectionNotEnabled(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_deletion_protection_none_and_denied(
    session: AccountSession, nfw: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, status = run_check(DeletionProtectionNotEnabled(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    firewall(nfw, "on", vpc("v"), True)
    deny(monkeypatch, NetworkFirewallCollector, "firewall", "network-firewall")
    result, status = run_check(DeletionProtectionNotEnabled(), session, REGION)
    assert status is Status.ERROR and not result.resources
    deny(monkeypatch, NetworkFirewallCollector, "firewall_list", "network-firewall")
    _, status = run_check(DeletionProtectionNotEnabled(), session, REGION)
    assert status is Status.ERROR
