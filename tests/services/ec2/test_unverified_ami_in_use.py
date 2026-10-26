from __future__ import annotations

from typing import Any

import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.ec2.checks.unverified_ami_in_use import UnverifiedAmiInUse
from awsccr.services.ec2.collector import Ec2Collector
from tests.helpers import by_id, deny, run_check
from tests.services.ec2.conftest import launch


def test_amazon_and_own_amis_verified(session: AccountSession, ec2: Any, ami: str) -> None:
    src = launch(ec2, ami)
    own = ec2.create_image(InstanceId=src, Name="golden")["ImageId"]
    launch(ec2, own)
    result, status = run_check(UnverifiedAmiInUse(), session)
    assert status is Status.NOT_VULNERABLE
    res = by_id(result)
    assert res[ami].details["owner_alias"] == "amazon"
    assert "owned by this account" in res[own].reason


def test_third_party_and_missing_unverified(
    session: AccountSession, ec2: Any, ami: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = launch(ec2, ami)
    gone = ec2.create_image(InstanceId=src, Name="old")["ImageId"]
    user = launch(ec2, gone)
    ec2.deregister_image(ImageId=gone)
    real = Ec2Collector.images_by_id

    def third_party(self: Ec2Collector, ids: list[str]) -> dict[str, dict[str, Any]]:
        found = real(self, ids)
        for img in found.values():
            if img.get("ImageOwnerAlias") == "amazon":
                img["ImageOwnerAlias"] = None
                img["OwnerId"] = "other-account"
        return found

    monkeypatch.setattr(Ec2Collector, "images_by_id", third_party)
    result, status = run_check(UnverifiedAmiInUse(), session)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res[gone].compliant and "not found" in res[gone].reason
    assert res[gone].details["used_by_instance_ids"] == [user]
    assert not res[ami].compliant and "another account" in res[ami].reason


def test_no_resources(session: AccountSession, ec2: Any) -> None:
    _, status = run_check(UnverifiedAmiInUse(), session)
    assert status is Status.NOT_APPLICABLE


def test_access_denied(
    session: AccountSession, ec2: Any, ami: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    launch(ec2, ami)
    deny(monkeypatch, Ec2Collector, "images_by_id")
    _, status = run_check(UnverifiedAmiInUse(), session)
    assert status is Status.ERROR
