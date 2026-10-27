"""S3-01 public access, S3-02 AuthenticatedUsers, S3-05 public write."""

from __future__ import annotations

from typing import Any

import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.s3.checks.s3_authenticated_users_bucket_access_enabled import (
    S3AuthenticatedUsersBucketAccessEnabled as AuthUsers,
)
from awsccr.services.s3.checks.s3_bucket_public_access import S3BucketPublicAccess as Public
from awsccr.services.s3.checks.s3_bucket_public_full_control_access import (
    S3BucketPublicFullControlAccess as PublicWrite,
)
from awsccr.services.s3.collector import S3Collector
from tests.helpers import by_id, deny, run_check
from tests.services.s3.conftest import (
    ACCOUNT,
    ALL_USERS,
    AUTH_USERS,
    BLOCK_ALL,
    block,
    bucket,
    grant,
    policy,
    public_read,
)

ALL_CHECKS = [Public, AuthUsers, PublicWrite]


def test_public_access_conditions(session: AccountSession, s3: Any) -> None:
    bucket(s3, "acl-public")
    grant(s3, "acl-public", ALL_USERS, "READ")
    bucket(s3, "policy-public", region="eu-west-1")
    policy(s3, "policy-public", public_read("policy-public"))
    bucket(s3, "no-bpa-private")
    bucket(s3, "locked")
    block(s3, "locked")
    result, status = run_check(Public(), session, region=None)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res["acl-public"].compliant and "AllUsers READ" in res["acl-public"].reason
    assert not res["policy-public"].compliant and res["policy-public"].region == "eu-west-1"
    assert res["policy-public"].details["rating_condition"].endswith("Public access allowed")
    assert not res["no-bpa-private"].compliant
    assert "ACLs prevent" in res["no-bpa-private"].details["rating_condition"]
    assert res["locked"].compliant
    assert res["locked"].arn == "arn:aws:s3:::locked"


def test_bucket_block_neutralises_public_settings(session: AccountSession, s3: Any) -> None:
    bucket(s3, "tidy")
    grant(s3, "tidy", ALL_USERS, "READ")
    policy(s3, "tidy", public_read("tidy"))
    block(s3, "tidy")
    _, status = run_check(Public(), session, region=None)
    assert status is Status.NOT_VULNERABLE


def test_account_block_applies_to_every_bucket(
    session: AccountSession, s3: Any, s3control: Any
) -> None:
    s3control.put_public_access_block(AccountId=ACCOUNT, PublicAccessBlockConfiguration=BLOCK_ALL)
    bucket(s3, "acl-public")
    grant(s3, "acl-public", ALL_USERS, "READ")
    result, status = run_check(Public(), session, region=None)
    assert status is Status.NOT_VULNERABLE
    assert result.evidence["account_block_public_access"] == BLOCK_ALL


def test_account_block_unreadable_is_error_and_treated_off(
    session: AccountSession, s3: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    bucket(s3, "locked")
    block(s3, "locked")
    deny(monkeypatch, S3Collector, "account_public_access_block", "s3control")
    result, status = run_check(Public(), session, region=None)
    assert status is Status.ERROR  # bucket alone is compliant, but the account read failed
    assert result.errors and by_id(result)["locked"].compliant


def test_authenticated_users(session: AccountSession, s3: Any) -> None:
    bucket(s3, "auth-read")
    grant(s3, "auth-read", AUTH_USERS, "READ")
    bucket(s3, "ignored")
    grant(s3, "ignored", AUTH_USERS, "READ")
    block(s3, "ignored")
    bucket(s3, "plain")
    result, status = run_check(AuthUsers(), session, region=None)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res["auth-read"].compliant
    assert res["ignored"].compliant and "not in effect" in res["ignored"].reason
    assert res["plain"].compliant


def test_bucket_owner_enforced_disables_acls(session: AccountSession, s3: Any) -> None:
    bucket(s3, "auth-read")
    grant(s3, "auth-read", AUTH_USERS, "READ")
    s3.put_bucket_ownership_controls(
        Bucket="auth-read",
        OwnershipControls={"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]},
    )
    _, status = run_check(AuthUsers(), session, region=None)
    assert status is Status.NOT_VULNERABLE


def test_public_write(session: AccountSession, s3: Any) -> None:
    bucket(s3, "acl-write")
    grant(s3, "acl-write", ALL_USERS, "WRITE")
    bucket(s3, "acl-full")
    grant(s3, "acl-full", AUTH_USERS, "FULL_CONTROL")
    bucket(s3, "policy-write")
    policy(
        s3,
        "policy-write",
        {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "s3:Put*", "Resource": "*"},
    )
    bucket(s3, "read-only")
    grant(s3, "read-only", ALL_USERS, "READ")
    result, status = run_check(PublicWrite(), session, region=None)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert not res["acl-write"].compliant and not res["acl-full"].compliant
    assert not res["policy-write"].compliant and "public policy" in res["policy-write"].reason
    assert res["read-only"].compliant


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_no_buckets(session: AccountSession, check: type) -> None:
    _, status = run_check(check(), session, region=None)
    assert status is Status.NOT_APPLICABLE


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_list_buckets_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    deny(monkeypatch, S3Collector, "buckets", "s3")
    _, status = run_check(check(), session, region=None)
    assert status is Status.ERROR


@pytest.mark.parametrize("check", ALL_CHECKS)
def test_per_bucket_denied_is_error_not_clean(
    session: AccountSession, s3: Any, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    bucket(s3, "b-denied")
    deny(monkeypatch, S3Collector, "acl", "s3")
    result, status = run_check(check(), session, region=None)
    assert status is Status.ERROR and not result.resources
