from __future__ import annotations

from typing import Any

import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.ec2.checks.imdsv2_not_enabled import Imdsv2NotEnabled
from awsccr.services.ec2.collector import Ec2Collector
from tests.helpers import by_id, deny, run_check
from tests.services.ec2.conftest import launch


def test_vulnerable(session: AccountSession, ec2: Any, ami: str) -> None:
    v1 = launch(ec2, ami)
    v2 = launch(ec2, ami, MetadataOptions={"HttpTokens": "required"})
    result, status = run_check(Imdsv2NotEnabled(), session)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res[v1].compliant and "HttpTokens=optional" in res[v1].reason
    assert res[v2].compliant
    assert result.evidence["instance_metadata_defaults"] == {"HttpTokens": "no-preference"}
    assert "public_ip" in res[v1].details and "instance_profile_arn" in res[v1].details


def test_not_vulnerable_and_terminated_ignored(session: AccountSession, ec2: Any, ami: str) -> None:
    launch(ec2, ami, MetadataOptions={"HttpTokens": "required"})
    gone = launch(ec2, ami)
    ec2.terminate_instances(InstanceIds=[gone])
    result, status = run_check(Imdsv2NotEnabled(), session)
    assert status is Status.NOT_VULNERABLE
    assert gone not in by_id(result)


def test_no_resources(session: AccountSession, ec2: Any) -> None:
    _, status = run_check(Imdsv2NotEnabled(), session)
    assert status is Status.NOT_APPLICABLE


def test_access_denied(session: AccountSession, ec2: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    deny(monkeypatch, Ec2Collector, "instances")
    _, status = run_check(Imdsv2NotEnabled(), session)
    assert status is Status.ERROR
