"""IAM-08 key rotation, IAM-12 SSH key rotation, IAM-13 unused keys."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.iam.checks.iam_access_keys_not_rotated import IamAccessKeysNotRotated
from awsccr.services.iam.checks.iam_ssh_public_keys_not_rotated import IamSshPublicKeysNotRotated
from awsccr.services.iam.checks.unused_access_keys_enabled import UnusedAccessKeysEnabled
from awsccr.services.iam.collector import IamCollector
from tests.helpers import deny, run_check

SSH_KEY = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDexample test@example"
KEY_CHECKS = [IamAccessKeysNotRotated, UnusedAccessKeysEnabled]


def user_with_key(iam: Any, name: str = "u") -> str:
    iam.create_user(UserName=name)
    key_id: str = iam.create_access_key(UserName=name)["AccessKey"]["AccessKeyId"]
    return key_id


def test_old_key_vulnerable_and_masked(
    session: AccountSession, iam: Any, advance: Callable[[float], None]
) -> None:
    key_id = user_with_key(iam)
    advance(120)
    result, status = run_check(IamAccessKeysNotRotated(), session, region=None)
    assert status is Status.VULNERABLE
    res = result.resources[0]
    assert res.id == f"u/****{key_id[-4:]}"
    assert key_id not in json.dumps(res.as_dict(), default=str)


def test_new_key_ok(session: AccountSession, iam: Any) -> None:
    user_with_key(iam)
    _, status = run_check(IamAccessKeysNotRotated(), session, region=None)
    assert status is Status.NOT_VULNERABLE


def test_inactive_keys_ignored(
    session: AccountSession, iam: Any, advance: Callable[[float], None]
) -> None:
    key_id = user_with_key(iam)
    iam.update_access_key(UserName="u", AccessKeyId=key_id, Status="Inactive")
    advance(120)
    for check in KEY_CHECKS:
        _, status = run_check(check(), session, region=None)
        assert status is Status.NOT_APPLICABLE


@pytest.mark.parametrize("check", KEY_CHECKS)
def test_no_keys(session: AccountSession, iam: Any, check: type) -> None:
    iam.create_user(UserName="nokeys")
    _, status = run_check(check(), session, region=None)
    assert status is Status.NOT_APPLICABLE


@pytest.mark.parametrize("check", KEY_CHECKS)
def test_list_keys_denied(
    session: AccountSession, iam: Any, monkeypatch: pytest.MonkeyPatch, check: type
) -> None:
    user_with_key(iam)
    deny(monkeypatch, IamCollector, "access_keys", "iam")
    _, status = run_check(check(), session, region=None)
    assert status is Status.ERROR


def test_unused_key_never_used(session: AccountSession, iam: Any) -> None:
    user_with_key(iam)
    result, status = run_check(UnusedAccessKeysEnabled(), session, region=None)
    assert status is Status.VULNERABLE
    assert "(never used; created 0 days ago)" in result.resources[0].reason


def test_unused_key_recently_used(
    session: AccountSession, iam: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from awsccr.core import clock

    user_with_key(iam)
    monkeypatch.setattr(
        IamCollector,
        "access_key_last_used",
        lambda self, k: {"LastUsedDate": clock.now(), "ServiceName": "s3"},
    )
    _, status = run_check(UnusedAccessKeysEnabled(), session, region=None)
    assert status is Status.NOT_VULNERABLE


def test_unused_key_last_used_denied(
    session: AccountSession, iam: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    user_with_key(iam)
    deny(monkeypatch, IamCollector, "access_key_last_used", "iam")
    _, status = run_check(UnusedAccessKeysEnabled(), session, region=None)
    assert status is Status.ERROR


def test_ssh_old_key(session: AccountSession, iam: Any, advance: Callable[[float], None]) -> None:
    iam.create_user(UserName="u")
    iam.upload_ssh_public_key(UserName="u", SSHPublicKeyBody=SSH_KEY)
    advance(100)
    _, status = run_check(IamSshPublicKeysNotRotated(), session, region=None)
    assert status is Status.VULNERABLE


def test_ssh_new_key(session: AccountSession, iam: Any) -> None:
    iam.create_user(UserName="u")
    iam.upload_ssh_public_key(UserName="u", SSHPublicKeyBody=SSH_KEY)
    _, status = run_check(IamSshPublicKeysNotRotated(), session, region=None)
    assert status is Status.NOT_VULNERABLE


def test_ssh_no_keys(session: AccountSession, iam: Any) -> None:
    iam.create_user(UserName="u")
    _, status = run_check(IamSshPublicKeysNotRotated(), session, region=None)
    assert status is Status.NOT_APPLICABLE


def test_ssh_denied(session: AccountSession, iam: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    iam.create_user(UserName="u")
    deny(monkeypatch, IamCollector, "ssh_public_keys", "iam")
    _, status = run_check(IamSshPublicKeysNotRotated(), session, region=None)
    assert status is Status.ERROR
