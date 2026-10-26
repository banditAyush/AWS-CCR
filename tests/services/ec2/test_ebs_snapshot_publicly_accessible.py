from __future__ import annotations

from typing import Any

import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.ec2.checks.ebs_snapshot_publicly_accessible import (
    EbsSnapshotPubliclyAccessible,
)
from awsccr.services.ec2.collector import Ec2Collector
from tests.helpers import by_id, deny, run_check


def snapshot(ec2: Any, public: bool = False, encrypted: bool = False) -> str:
    vol = ec2.create_volume(AvailabilityZone="us-east-1a", Size=1, Encrypted=encrypted)
    sid: str = ec2.create_snapshot(VolumeId=vol["VolumeId"])["SnapshotId"]
    if public:
        ec2.modify_snapshot_attribute(
            SnapshotId=sid,
            Attribute="createVolumePermission",
            OperationType="add",
            GroupNames=["all"],
        )
    return sid


def test_vulnerable(session: AccountSession, ec2: Any) -> None:
    public = snapshot(ec2, public=True)
    private = snapshot(ec2, encrypted=True)
    result, status = run_check(EbsSnapshotPubliclyAccessible(), session)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res[public].compliant and "NOT encrypted" in res[public].reason
    assert res[private].compliant and res[private].details["encrypted"] is True
    assert result.evidence["snapshot_block_public_access_state"] == "unblocked"


def test_not_vulnerable(session: AccountSession, ec2: Any) -> None:
    snapshot(ec2)
    _, status = run_check(EbsSnapshotPubliclyAccessible(), session)
    assert status is Status.NOT_VULNERABLE


def test_no_resources(session: AccountSession, ec2: Any) -> None:
    _, status = run_check(EbsSnapshotPubliclyAccessible(), session)
    assert status is Status.NOT_APPLICABLE


def test_access_denied(session: AccountSession, ec2: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    deny(monkeypatch, Ec2Collector, "snapshots")
    result, status = run_check(EbsSnapshotPubliclyAccessible(), session)
    assert status is Status.ERROR
    assert result.errors[0].error_type == "AccessDenied"


def test_per_snapshot_denial_is_error_not_clean(
    session: AccountSession, ec2: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    snapshot(ec2)
    deny(monkeypatch, Ec2Collector, "snapshot_create_volume_permissions")
    result, status = run_check(EbsSnapshotPubliclyAccessible(), session)
    assert status is Status.ERROR and result.resources == []


def test_evidence_failure_is_noted_not_error(
    session: AccountSession, ec2: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    snapshot(ec2)
    deny(monkeypatch, Ec2Collector, "snapshot_block_public_access_state")
    result, status = run_check(EbsSnapshotPubliclyAccessible(), session)
    assert status is Status.NOT_VULNERABLE
    assert result.evidence["snapshot_block_public_access_state"]["unavailable"] == "AccessDenied"
    assert any("unavailable" in n for n in result.notes)
