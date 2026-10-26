from __future__ import annotations

import threading

import boto3
import pytest
from botocore.stub import Stubber

from awsccr.core import aws_helpers
from awsccr.core.aws_helpers import (
    RECORDER,
    AccessDenied,
    AwsCallError,
    CredentialError,
    NotFound,
    ReadOnlyViolation,
    ServiceNotEnabled,
    Throttled,
    classify,
    is_read_only,
)


def ec2() -> object:
    return boto3.client("ec2", region_name="us-east-1")


@pytest.mark.parametrize(
    ("code", "cls"),
    [
        ("AccessDenied", AccessDenied),
        ("UnauthorizedOperation", AccessDenied),
        ("AccessDeniedException", AccessDenied),
        ("OptInRequired", ServiceNotEnabled),
        ("SubscriptionRequiredException", ServiceNotEnabled),
        ("Throttling", Throttled),
        ("RequestLimitExceeded", Throttled),
        ("NoSuchEntity", NotFound),
        ("ResourceNotFoundException", NotFound),
        ("InvalidClientTokenId", CredentialError),
        ("SomethingElse", AwsCallError),
    ],
)
def test_classify(code: str, cls: type[AwsCallError]) -> None:
    assert classify(code) is cls


def test_read_only_policy() -> None:
    assert is_read_only("DescribeInstances")
    assert is_read_only("GetAccountSummary")
    assert is_read_only("GenerateCredentialReport")
    for op in (
        "TerminateInstances",
        "PutBucketPolicy",
        "DeleteUser",
        "CreateTags",
        "ModifyInstanceAttribute",
        "StartInstances",
        "UpdateFunctionConfiguration",
        "GetSecretValue",
        "GetObject",
        "GetPasswordData",
        "Scan",
        "BatchGetItem",
    ):
        assert not is_read_only(op), op


def test_mutating_call_refused_before_sending() -> None:
    client = boto3.client("ec2", region_name="us-east-1")
    with Stubber(client) as stub, pytest.raises(ReadOnlyViolation):
        aws_helpers.call(client, "terminate_instances", InstanceIds=["i-1"])
    stub.assert_no_pending_responses()
    assert RECORDER.operations() == []


def test_unknown_operation_rejected() -> None:
    with pytest.raises(ValueError, match="no operation"):
        aws_helpers.call(boto3.client("ec2", region_name="us-east-1"), "describe_unicorns")


def test_client_error_translated_and_recorded() -> None:
    client = boto3.client("elbv2", region_name="us-east-1")
    with Stubber(client) as stub:
        stub.add_client_error(
            "describe_load_balancers", "AccessDenied", "User: x is not authorized"
        )
        with pytest.raises(AccessDenied) as info:
            aws_helpers.call(client, "describe_load_balancers")
    err = info.value
    assert err.operation == "DescribeLoadBalancers"
    assert err.service == "elbv2"
    ce = err.to_check_error("123456789012", "us-east-1")
    assert ce.error_type == "AccessDenied" and ce.region == "us-east-1"
    [op] = RECORDER.operations()
    assert (op.service, op.signing_name, op.operation) == (
        "elbv2",
        "elasticloadbalancing",
        "DescribeLoadBalancers",
    )


def test_long_messages_truncated() -> None:
    client = boto3.client("ec2", region_name="us-east-1")
    with Stubber(client) as stub:
        stub.add_client_error("describe_volumes", "Throttling", "x" * 1000)
        with pytest.raises(Throttled) as info:
            aws_helpers.call(client, "describe_volumes")
    assert len(info.value.message) <= aws_helpers.MAX_MESSAGE


def test_paginate_collects_all_pages(aws: None) -> None:
    client = boto3.client("iam", region_name="us-east-1")
    for i in range(5):
        client.create_user(UserName=f"u{i}")
    users = aws_helpers.paginate(client, "list_users", "Users", PaginationConfig={"PageSize": 2})
    assert sorted(u["UserName"] for u in users) == [f"u{i}" for i in range(5)]


def test_paginate_error_translated() -> None:
    client = boto3.client("iam", region_name="us-east-1")
    with Stubber(client) as stub:
        stub.add_client_error("list_users", "AccessDenied", "no")
        with pytest.raises(AccessDenied):
            aws_helpers.paginate(client, "list_users", "Users")


def test_recorder_thread_safe() -> None:
    rec = aws_helpers.OperationRecorder()
    op = aws_helpers.RecordedOperation("ec2", "ec2", "DescribeX", "describe_x")
    threads = [threading.Thread(target=rec.record, args=(op,)) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert rec.operations() == [op]
