"""WORKSPACES-01 volume encryption (fixture data; moto needs a registered directory)."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.workspaces.checks.workspaces_storage_encryption import (
    WorkspacesStorageEncryption,
)
from awsccr.services.workspaces.collector import WorkSpacesCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"


def ws(wid: str, root: bool, user: bool, key: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "WorkspaceId": wid,
        "UserName": f"user-{wid}",
        "DirectoryId": "d-1",
        "RootVolumeEncryptionEnabled": root,
        "UserVolumeEncryptionEnabled": user,
    }
    if key:
        out["VolumeEncryptionKey"] = key
    return out


@pytest.fixture
def install(monkeypatch: pytest.MonkeyPatch, aws: None) -> Any:
    def set_items(items: list[dict[str, Any]]) -> None:
        monkeypatch.setattr(WorkSpacesCollector, "workspaces", lambda self: items)

    return set_items


def test_encryption(session: AccountSession, install: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    install(
        [
            ws("ws-plain", False, False),
            ws("ws-half", True, False, cmk),
            ws("ws-managed", True, True, "alias/aws/workspaces"),
            ws("ws-cmk", True, True, cmk),
        ]
    )
    result, status = run_check(WorkspacesStorageEncryption(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.id: r for r in result.resources}
    assert res["ws-plain"].details["rating_condition"] == "No encryption present"
    assert "root, user" in res["ws-plain"].reason
    assert res["ws-half"].details["rating_condition"] == "No encryption present"
    assert res["ws-managed"].details["rating_condition"] == "Encryption present, not using CMK"
    assert res["ws-cmk"].compliant and res["ws-cmk"].name == "user-ws-cmk (ws-cmk)"


def test_clean(session: AccountSession, install: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    install([ws("ws-cmk", True, True, cmk)])
    _, status = run_check(WorkspacesStorageEncryption(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_none_from_moto_and_denied(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch, aws: None
) -> None:
    _, status = run_check(WorkspacesStorageEncryption(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, WorkSpacesCollector, "workspaces", "workspaces")
    _, status = run_check(WorkspacesStorageEncryption(), session, REGION)
    assert status is Status.ERROR


def test_key_unreadable_is_error(session: AccountSession, install: Any) -> None:
    install([ws("ws-x", True, True, "arn:aws:kms:us-east-1:123456789012:key/missing")])
    result, status = run_check(WorkspacesStorageEncryption(), session, REGION)
    assert status is Status.ERROR and not result.resources
