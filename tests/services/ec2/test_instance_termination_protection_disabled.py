from __future__ import annotations

from typing import Any

import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.ec2.checks.instance_termination_protection_disabled import (
    InstanceTerminationProtectionDisabled as Check,
)
from awsccr.services.ec2.collector import Ec2Collector
from tests.helpers import by_id, deny, run_check
from tests.services.ec2.conftest import launch


def protected(ec2: Any, ami: str) -> str:
    # moto ignores DisableApiTermination on run_instances; set it explicitly.
    iid = launch(ec2, ami)
    ec2.modify_instance_attribute(InstanceId=iid, DisableApiTermination={"Value": True})
    return iid


def test_vulnerable(session: AccountSession, ec2: Any, ami: str) -> None:
    off = launch(ec2, ami)
    on = protected(ec2, ami)
    result, status = run_check(Check(), session)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res[off].compliant and res[on].compliant


def test_not_vulnerable(session: AccountSession, ec2: Any, ami: str) -> None:
    protected(ec2, ami)
    _, status = run_check(Check(), session)
    assert status is Status.NOT_VULNERABLE


def test_no_resources(session: AccountSession, ec2: Any) -> None:
    _, status = run_check(Check(), session)
    assert status is Status.NOT_APPLICABLE


def test_access_denied(
    session: AccountSession, ec2: Any, ami: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    launch(ec2, ami)
    deny(monkeypatch, Ec2Collector, "instance_attribute")
    _, status = run_check(Check(), session)
    assert status is Status.ERROR
