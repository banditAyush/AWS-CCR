from __future__ import annotations

from typing import Any

import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.ec2.checks.default_unchanged_sec_group_in_use_with_ec2_instance import (
    DefaultUnchangedSecGroupInUseWithEc2Instance as Check,
)
from awsccr.services.ec2.collector import Ec2Collector
from tests.helpers import deny, run_check
from tests.services.ec2.conftest import launch


def default_sg(ec2: Any) -> dict[str, Any]:
    groups = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": ["default"]}])
    return groups["SecurityGroups"][0]  # type: ignore[no-any-return]


def test_vulnerable_in_use(session: AccountSession, ec2: Any, ami: str) -> None:
    launch(ec2, ami)  # default VPC instance gets the default SG
    result, status = run_check(Check(), session)
    assert status is Status.VULNERABLE
    res = result.vulnerable_resources[0]
    assert res.details["in_use"] and res.details["attached_instance_ids"]


def test_restricted_default_in_use_is_compliant(
    session: AccountSession, ec2: Any, ami: str
) -> None:
    sg = default_sg(ec2)
    if sg["IpPermissions"]:
        ec2.revoke_security_group_ingress(GroupId=sg["GroupId"], IpPermissions=sg["IpPermissions"])
    ec2.revoke_security_group_egress(GroupId=sg["GroupId"], IpPermissions=sg["IpPermissionsEgress"])
    launch(ec2, ami)
    _, status = run_check(Check(), session)
    assert status is Status.NOT_VULNERABLE


def test_not_in_use(session: AccountSession, ec2: Any) -> None:
    result, status = run_check(Check(), session)
    assert status is Status.NOT_VULNERABLE
    assert "not attached" in result.resources[0].reason


def test_no_resources(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Ec2Collector, "security_groups", lambda self: [])
    _, status = run_check(Check(), session)
    assert status is Status.NOT_APPLICABLE


def test_access_denied(session: AccountSession, monkeypatch: pytest.MonkeyPatch) -> None:
    deny(monkeypatch, Ec2Collector, "network_interfaces")
    _, status = run_check(Check(), session)
    assert status is Status.ERROR


def test_unchanged_detection() -> None:
    from awsccr.services.ec2.checks.default_unchanged_sec_group_in_use_with_ec2_instance import (
        _is_default_egress,
        _is_default_ingress,
    )

    g = {
        "GroupId": "sg-1",
        "IpPermissions": [{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": "sg-1"}]}],
        "IpPermissionsEgress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
    }
    assert _is_default_ingress(g) and _is_default_egress(g)
    g["IpPermissions"][0]["IpRanges"] = [{"CidrIp": "10.0.0.0/8"}]
    assert not _is_default_ingress(g)
