from __future__ import annotations

from typing import Any

import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.ec2.checks.ebs_volume_not_encrypted_default_ebs_encryption_is_disabled import (
    EbsVolumeNotEncryptedDefaultEbsEncryptionIsDisabled as Check,
)
from awsccr.services.ec2.collector import Ec2Collector
from tests.helpers import by_id, deny, run_check
from tests.services.ec2.conftest import launch


def test_vulnerable_volume_and_default(session: AccountSession, ec2: Any) -> None:
    plain = ec2.create_volume(AvailabilityZone="us-east-1a", Size=1)["VolumeId"]
    enc = ec2.create_volume(AvailabilityZone="us-east-1a", Size=1, Encrypted=True)["VolumeId"]
    result, status = run_check(Check(), session)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res[plain].compliant and res[enc].compliant
    setting = next(r for r in result.resources if r.resource_type == "ebs-encryption-by-default")
    assert not setting.compliant


def test_default_disabled_alone_is_vulnerable(session: AccountSession, ec2: Any) -> None:
    _, status = run_check(Check(), session)
    assert status is Status.VULNERABLE


def test_not_vulnerable(session: AccountSession, ec2: Any) -> None:
    ec2.enable_ebs_encryption_by_default()
    ec2.create_volume(AvailabilityZone="us-east-1a", Size=1, Encrypted=True)
    _, status = run_check(Check(), session)
    assert status is Status.NOT_VULNERABLE


def test_no_volumes_default_on(session: AccountSession, ec2: Any) -> None:
    ec2.enable_ebs_encryption_by_default()
    result, status = run_check(Check(), session)
    assert status is Status.NOT_VULNERABLE
    assert [r.resource_type for r in result.resources] == ["ebs-encryption-by-default"]


def test_access_denied(session: AccountSession, ec2: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    deny(monkeypatch, Ec2Collector, "volumes")
    ec2.enable_ebs_encryption_by_default()
    _, status = run_check(Check(), session)
    assert status is Status.ERROR


def tag_web(ec2: Any, ami: str) -> tuple[str, str]:
    iid = launch(
        ec2,
        ami,
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "web"}]}],
    )
    vol = ec2.describe_volumes(Filters=[{"Name": "attachment.instance-id", "Values": [iid]}])
    return iid, vol["Volumes"][0]["VolumeId"]


def test_unnamed_volume_named_after_instance(session: AccountSession, ec2: Any, ami: str) -> None:
    iid, vid = tag_web(ec2, ami)
    result, _ = run_check(Check(), session)
    res = by_id(result)
    assert res[vid].name == f"{vid} (web)"
    assert res[vid].details["attached_instances"] == ["web"]
    assert res[vid].details["attached_instance_ids"] == [iid]


def test_instance_lookup_denied_keeps_ids(
    session: AccountSession, ec2: Any, ami: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    iid, vid = tag_web(ec2, ami)
    deny(monkeypatch, Ec2Collector, "instances")
    result, status = run_check(Check(), session)
    assert status is Status.VULNERABLE and not result.errors
    assert by_id(result)[vid].name == f"{vid} ({iid})"
    assert any("Instance names unavailable" in n for n in result.notes)
