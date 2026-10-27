"""Unit tests for shared/s3.py and the S3 collector helpers."""

from __future__ import annotations

from awsccr.services.s3.collector import location_to_region
from awsccr.shared.s3 import (
    PublicAccess,
    denies_insecure_transport,
    is_public_principal,
    public_write_statements,
)


def doc(*statements: dict[str, object]) -> dict[str, object]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def test_location_to_region() -> None:
    assert location_to_region(None) == "us-east-1"
    assert location_to_region("") == "us-east-1"
    assert location_to_region("EU") == "eu-west-1"
    assert location_to_region("ap-south-1") == "ap-south-1"


def test_public_principal() -> None:
    assert is_public_principal("*") and is_public_principal({"AWS": ["*"]})
    assert not is_public_principal({"AWS": "arn:aws:iam::123456789012:root"})
    assert not is_public_principal({"Service": "cloudtrail.amazonaws.com"})


def test_public_write_statements() -> None:
    write = {"Effect": "Allow", "Principal": "*", "Action": "s3:DeleteObject", "Resource": "*"}
    not_action = {"Effect": "Allow", "Principal": "*", "NotAction": "s3:GetObject", "Resource": "*"}
    read = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}
    scoped = {
        "Effect": "Allow",
        "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
        "Action": "s3:*",
        "Resource": "*",
    }
    assert len(public_write_statements(doc(write, not_action, read, scoped))) == 2
    assert public_write_statements(None) == []


def test_denies_insecure_transport_requires_deny_all_principals() -> None:
    base = {
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Resource": "*",
        "Condition": {"Bool": {"aws:SecureTransport": ["false"]}},
    }
    assert denies_insecure_transport(doc(base))
    assert not denies_insecure_transport(doc({**base, "Effect": "Allow"}))
    assert not denies_insecure_transport(doc({**base, "Principal": {"AWS": "arn:x"}}))
    assert not denies_insecure_transport(
        doc({**base, "Condition": {"Bool": {"aws:SecureTransport": "true"}}})
    )
    assert not denies_insecure_transport(None)


def test_effective_block_combines_account_and_bucket() -> None:
    access = PublicAccess(
        bucket="b",
        account_block={"BlockPublicAcls": True, "IgnorePublicAcls": True},
        bucket_block={"BlockPublicPolicy": True},
        acls_disabled=False,
        public_grants=[{"grantee": "AllUsers", "permission": "READ"}],
        policy_public=True,
    )
    assert access.missing_block_flags == ["RestrictPublicBuckets"]
    assert access.effective_public_grants == []  # IgnorePublicAcls from the account
    assert access.policy_effective_public and access.is_public
