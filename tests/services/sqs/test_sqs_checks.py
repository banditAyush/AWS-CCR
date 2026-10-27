"""SQS-01 encryption and SQS-02 exposed queue policies."""

from __future__ import annotations

import json
from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.kms.collector import KmsCollector
from awsccr.services.sqs.checks.sqs_queue_encryption import SqsQueueEncryption
from awsccr.services.sqs.checks.sqs_queue_exposed import SqsQueueExposed
from awsccr.services.sqs.collector import SqsCollector
from tests.helpers import by_id, deny, run_check

REGION = "us-east-1"
FOREIGN = "1111" + "2222" + "3333"


@pytest.fixture
def sqs(aws: None) -> Any:
    return boto3.client("sqs", region_name=REGION)


def queue(sqs: Any, name: str, **attrs: str) -> str:
    url: str = sqs.create_queue(QueueName=name, Attributes=attrs)["QueueUrl"]
    return url


def policy(principal: Any, condition: dict[str, Any] | None = None) -> str:
    stmt: dict[str, Any] = {
        "Sid": "S1",
        "Effect": "Allow",
        "Principal": principal,
        "Action": "sqs:SendMessage",
        "Resource": "*",
    }
    if condition:
        stmt["Condition"] = condition
    return json.dumps({"Version": "2012-10-17", "Statement": [stmt]})


def test_encryption(session: AccountSession, sqs: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["KeyId"]
    plain = queue(sqs, "plain", SqsManagedSseEnabled="false")
    sse = queue(sqs, "sse", SqsManagedSseEnabled="true")
    managed = queue(sqs, "managed", KmsMasterKeyId="alias/aws/sqs")
    custom = queue(sqs, "custom", KmsMasterKeyId=cmk)
    result, status = run_check(SqsQueueEncryption(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert res[plain].details["rating_condition"] == "No encryption present"
    assert res[sse].details["rating_condition"] == "Encryption present, not using CMK"
    assert res[managed].details["rating_condition"] == "Encryption present, not using CMK"
    assert res[custom].compliant and res[custom].name == "custom"


def test_encryption_clean(session: AccountSession, sqs: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["KeyId"]
    queue(sqs, "custom", KmsMasterKeyId=cmk)
    _, status = run_check(SqsQueueEncryption(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_encryption_key_unreadable(
    session: AccountSession, sqs: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    queue(sqs, "custom", KmsMasterKeyId="1234abcd-12ab-34cd-56ef-1234567890ab")
    deny(monkeypatch, KmsCollector, "describe_key", "kms")
    result, status = run_check(SqsQueueEncryption(), session, REGION)
    assert status is Status.ERROR and not result.resources


def test_exposed(session: AccountSession, sqs: Any) -> None:
    public = queue(sqs, "public", Policy=policy("*"))
    shared = queue(sqs, "shared", Policy=policy({"AWS": f"arn:aws:iam::{FOREIGN}:root"}))
    scoped = queue(
        sqs,
        "scoped",
        Policy=policy(
            "*", {"ArnEquals": {"aws:SourceArn": "arn:aws:sns:us-east-1:123456789012:t"}}
        ),
    )
    private = queue(sqs, "private")
    result, status = run_check(SqsQueueExposed(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_id(result)
    assert res[public].details["rating_condition"] == "Queue URL publicly accessible"
    assert not res[shared].compliant and res[shared].details["foreign_accounts"] == [FOREIGN]
    assert "rating_condition" not in res[shared].details
    assert res[scoped].compliant and res[private].compliant


def test_exposed_clean(session: AccountSession, sqs: Any) -> None:
    queue(sqs, "private")
    _, status = run_check(SqsQueueExposed(), session, REGION)
    assert status is Status.NOT_VULNERABLE


@pytest.mark.parametrize("check", [SqsQueueEncryption, SqsQueueExposed])
def test_no_queues_and_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, SqsCollector, "queue_urls", "sqs")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR


def test_attributes_denied(
    session: AccountSession, sqs: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    queue(sqs, "q")
    deny(monkeypatch, SqsCollector, "attributes", "sqs")
    result, status = run_check(SqsQueueExposed(), session, REGION)
    assert status is Status.ERROR and not result.resources
