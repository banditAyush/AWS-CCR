"""EC2-08 (admin ports) and EC2-09 (service ports), plus the shared exposure logic."""

from __future__ import annotations

from typing import Any

import pytest

from awsccr.core.config import ChecksConfig
from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.ec2.checks.security_group_allows_unrestricted_access_to_service_ports import (
    SecurityGroupAllowsUnrestrictedAccessToServicePorts as ServicePorts,
)
from awsccr.services.ec2.checks.security_groups_with_unrestricted_access_to_common_admin_ports import (  # noqa: E501
    SecurityGroupsWithUnrestrictedAccessToCommonAdminPorts as AdminPorts,
)
from awsccr.services.ec2.collector import Ec2Collector
from awsccr.shared.security_groups import display_name, exposed_ports, open_ingress
from tests.helpers import by_id, deny, run_check


def sg(ec2: Any, name: str, perms: list[dict[str, Any]]) -> str:
    vpc = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    gid: str = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
    if perms:
        ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=perms)
    return gid


def tcp(port: int, to: int | None = None, cidr: str = "0.0.0.0/0") -> dict[str, Any]:
    return {
        "IpProtocol": "tcp",
        "FromPort": port,
        "ToPort": to or port,
        "IpRanges": [{"CidrIp": cidr}],
    }


@pytest.mark.parametrize(
    ("check", "open_perm", "safe_perm"),
    [
        (AdminPorts, tcp(22), tcp(22, cidr="10.0.0.0/8")),
        (ServicePorts, tcp(3306), tcp(443)),
    ],
)
def test_vulnerable_and_not(
    session: AccountSession,
    ec2: Any,
    check: type,
    open_perm: dict[str, Any],
    safe_perm: dict[str, Any],
) -> None:
    bad = sg(ec2, "bad", [open_perm])
    ok = sg(ec2, "ok", [safe_perm])
    result, status = run_check(check(), session)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res[bad].compliant and res[ok].compliant
    assert "Not currently attached" in res[bad].reason
    assert res[bad].details["exposures"]


@pytest.mark.parametrize("check", [AdminPorts, ServicePorts])
def test_not_vulnerable(session: AccountSession, ec2: Any, check: type) -> None:
    sg(ec2, "ok", [tcp(443)])
    _, status = run_check(check(), session)
    assert status is Status.NOT_VULNERABLE


@pytest.mark.parametrize("check", [AdminPorts, ServicePorts])
def test_no_resources(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch, check: type
) -> None:
    monkeypatch.setattr(Ec2Collector, "security_groups", lambda self: [])
    _, status = run_check(check(), session)
    assert status is Status.NOT_APPLICABLE


@pytest.mark.parametrize("check", [AdminPorts, ServicePorts])
def test_access_denied(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch, check: type
) -> None:
    deny(monkeypatch, Ec2Collector, "security_groups")
    _, status = run_check(check(), session)
    assert status is Status.ERROR


def test_ports_come_from_config(session: AccountSession, ec2: Any) -> None:
    sg(ec2, "custom", [tcp(2222)])
    cfg = ChecksConfig(thresholds={"admin_ports": [2222]})
    _, status = run_check(AdminPorts(), session, config=cfg)
    assert status is Status.VULNERABLE


def test_exposure_logic() -> None:
    def group(*perms: dict[str, Any]) -> dict[str, Any]:
        return {"IpPermissions": list(perms)}

    all_traffic = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    assert [e.port for e in exposed_ports(group(all_traffic), [22, 3389])] == [22, 3389]
    rng = {
        "IpProtocol": "tcp",
        "FromPort": 0,
        "ToPort": 65535,
        "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
    }
    assert exposed_ports(group(rng), [22])[0].source == "::/0"
    udp = {
        "IpProtocol": "udp",
        "FromPort": 3389,
        "ToPort": 3389,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
    }
    assert exposed_ports(group(udp), [3389])
    icmp = {
        "IpProtocol": "icmp",
        "FromPort": -1,
        "ToPort": -1,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
    }
    assert exposed_ports(group(icmp), [22]) == []
    assert len(open_ingress(group(icmp))) == 1
    private = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}
    assert exposed_ports(group(private), [22]) == []
    proto6 = {
        "IpProtocol": "6",
        "FromPort": 20,
        "ToPort": 25,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
    }
    assert [e.port for e in exposed_ports(group(proto6), [21, 22, 3389])] == [21, 22]


def test_display_name_disambiguates_default_groups() -> None:
    assert display_name({"GroupId": "sg-1", "GroupName": "web", "VpcId": "vpc-a"}) == "web"
    assert display_name({"GroupId": "sg-2", "GroupName": "default", "VpcId": "vpc-a"}) == (
        "default (vpc-a)"
    )
    assert display_name({"GroupId": "sg-3"}) == "sg-3"
