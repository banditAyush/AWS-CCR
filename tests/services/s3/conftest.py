"""S3 test fixtures: buckets in two regions."""

from __future__ import annotations

import json
from typing import Any

import boto3
import pytest

ACCOUNT = "123456789012"
ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTH_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
BLOCK_ALL = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


@pytest.fixture
def s3(aws: None) -> Any:
    return boto3.client("s3", region_name="us-east-1")


@pytest.fixture
def s3control(aws: None) -> Any:
    return boto3.client("s3control", region_name="us-east-1")


def bucket(s3: Any, name: str, region: str = "us-east-1", **kwargs: Any) -> str:
    client = boto3.client("s3", region_name=region)
    if region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
    client.create_bucket(Bucket=name, **kwargs)
    return name


def block(s3: Any, name: str, **flags: bool) -> None:
    s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={**BLOCK_ALL, **flags})


def policy(s3: Any, name: str, *statements: dict[str, Any]) -> None:
    s3.put_bucket_policy(
        Bucket=name, Policy=json.dumps({"Version": "2012-10-17", "Statement": list(statements)})
    )


def grant(s3: Any, name: str, uri: str, permission: str) -> None:
    owner = s3.get_bucket_acl(Bucket=name)["Owner"]
    s3.put_bucket_acl(
        Bucket=name,
        AccessControlPolicy={
            "Owner": owner,
            "Grants": [
                {
                    "Grantee": {"Type": "CanonicalUser", "ID": owner["ID"]},
                    "Permission": "FULL_CONTROL",
                },
                {"Grantee": {"Type": "Group", "URI": uri}, "Permission": permission},
            ],
        },
    )


def public_read(name: str) -> dict[str, Any]:
    return {
        "Sid": "PublicRead",
        "Effect": "Allow",
        "Principal": "*",
        "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:::{name}/*",
    }
