from __future__ import annotations

from typing import Any

import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.ec2.checks.ami_publicly_accessible import AmiPubliclyAccessible
from awsccr.services.ec2.collector import Ec2Collector
from tests.helpers import by_id, deny, run_check
from tests.services.ec2.conftest import launch


def own_image(ec2: Any, ami: str, name: str) -> str:
    iid = launch(ec2, ami)
    image_id: str = ec2.create_image(InstanceId=iid, Name=name)["ImageId"]
    return image_id


def test_vulnerable(session: AccountSession, ec2: Any, ami: str) -> None:
    public = own_image(ec2, ami, "pub")
    private = own_image(ec2, ami, "priv")
    ec2.modify_image_attribute(ImageId=public, LaunchPermission={"Add": [{"Group": "all"}]})
    result, status = run_check(AmiPubliclyAccessible(), session)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res[public].compliant and res[private].compliant
    assert res[public].name == "pub"


def test_not_vulnerable(session: AccountSession, ec2: Any, ami: str) -> None:
    own_image(ec2, ami, "priv")
    _, status = run_check(AmiPubliclyAccessible(), session)
    assert status is Status.NOT_VULNERABLE


def test_no_resources(session: AccountSession, ec2: Any) -> None:
    _, status = run_check(AmiPubliclyAccessible(), session)
    assert status is Status.NOT_APPLICABLE


def test_access_denied(session: AccountSession, ec2: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    deny(monkeypatch, Ec2Collector, "own_images")
    _, status = run_check(AmiPubliclyAccessible(), session)
    assert status is Status.ERROR
