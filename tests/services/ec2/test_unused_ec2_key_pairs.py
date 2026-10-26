from __future__ import annotations

from typing import Any

import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.ec2.checks.unused_ec2_key_pairs import UnusedEc2KeyPairs
from awsccr.services.ec2.collector import Ec2Collector
from tests.helpers import deny, run_check
from tests.services.ec2.conftest import launch


def test_vulnerable(session: AccountSession, ec2: Any, ami: str) -> None:
    ec2.create_key_pair(KeyName="used")
    ec2.create_key_pair(KeyName="unused")
    launch(ec2, ami, KeyName="used")
    result, status = run_check(UnusedEc2KeyPairs(), session)
    assert status is Status.VULNERABLE
    by_name = {r.name: r for r in result.resources}
    assert by_name["used"].compliant and not by_name["unused"].compliant
    assert any("launch templates" in n for n in result.notes)


def test_not_vulnerable(session: AccountSession, ec2: Any, ami: str) -> None:
    ec2.create_key_pair(KeyName="used")
    launch(ec2, ami, KeyName="used")
    _, status = run_check(UnusedEc2KeyPairs(), session)
    assert status is Status.NOT_VULNERABLE


def test_no_resources(session: AccountSession, ec2: Any) -> None:
    _, status = run_check(UnusedEc2KeyPairs(), session)
    assert status is Status.NOT_APPLICABLE


def test_access_denied(session: AccountSession, ec2: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    deny(monkeypatch, Ec2Collector, "key_pairs")
    _, status = run_check(UnusedEc2KeyPairs(), session)
    assert status is Status.ERROR
