"""SNS-01 encryption, SNS-02 public publish/subscribe, SNS-03 exposed topics."""

from __future__ import annotations

import json
from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.kms.collector import KmsCollector
from awsccr.services.sns.checks.sns_topic_encryption import SnsTopicEncryption
from awsccr.services.sns.checks.sns_topic_exposed import SnsTopicExposed
from awsccr.services.sns.checks.sns_topic_publicly_accessible_for_publishing_subscription import (
    SnsTopicPubliclyAccessibleForPublishingSubscription as SnsPublic,
)
from awsccr.services.sns.collector import SnsCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
ACCOUNT = "123456789012"
FOREIGN = "1111" + "2222" + "3333"


@pytest.fixture
def sns(aws: None) -> Any:
    return boto3.client("sns", region_name=REGION)


def topic(sns: Any, name: str, **attrs: str) -> str:
    arn: str = sns.create_topic(Name=name, Attributes=attrs)["TopicArn"]
    return arn


def policy(*stmts: dict[str, Any]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(stmts)})


def stmt(sid: str, principal: Any, action: Any, condition: Any = None) -> dict[str, Any]:
    s = {"Sid": sid, "Effect": "Allow", "Principal": principal, "Action": action, "Resource": "*"}
    if condition:
        s["Condition"] = condition
    return s


def by_name(result: Any) -> dict[str, Any]:
    return {r.name: r for r in result.resources}


# ---------------------------------------------------------------- SNS-01


def test_encryption(session: AccountSession, sns: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["KeyId"]
    topic(sns, "plain")
    topic(sns, "managed", KmsMasterKeyId="alias/aws/sns")
    topic(sns, "cmk", KmsMasterKeyId=cmk)
    result, status = run_check(SnsTopicEncryption(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["plain"].details["rating_condition"] == "No encryption present"
    assert res["managed"].details["rating_condition"] == "Encryption present, not using CMK"
    assert res["cmk"].compliant


def test_encryption_aws_managed_key_by_id(
    session: AccountSession, sns: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    topic(sns, "managed", KmsMasterKeyId="1234abcd-12ab-34cd-56ef-1234567890ab")
    monkeypatch.setattr(KmsCollector, "describe_key", lambda self, k: {"KeyManager": "AWS"})
    result, _ = run_check(SnsTopicEncryption(), session, REGION)
    assert not result.resources[0].compliant


def test_encryption_clean(session: AccountSession, sns: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    topic(sns, "cmk", KmsMasterKeyId=cmk)
    _, status = run_check(SnsTopicEncryption(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_encryption_key_lookup_denied(
    session: AccountSession, sns: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    topic(sns, "cmk", KmsMasterKeyId="some-key")
    deny(monkeypatch, KmsCollector, "describe_key", "kms")
    result, status = run_check(SnsTopicEncryption(), session, REGION)
    assert status is Status.ERROR and not result.resources


# ---------------------------------------------------------------- SNS-02 / SNS-03


def make_policy_topics(sns: Any) -> None:
    own = f"arn:aws:iam::{ACCOUNT}:root"
    topic(sns, "default")  # moto's default policy: Principal * with SourceOwner condition
    topic(sns, "pub", Policy=policy(stmt("AnyPublish", "*", "SNS:Publish")))
    topic(sns, "sub", Policy=policy(stmt("AnySub", {"AWS": "*"}, ["sns:Subscribe"])))
    topic(sns, "wild", Policy=policy(stmt("AnyAll", "*", "sns:*")))
    topic(sns, "read", Policy=policy(stmt("AnyRead", "*", "SNS:GetTopicAttributes")))
    topic(sns, "partner", Policy=policy(stmt("Partner", {"AWS": FOREIGN}, "SNS:Publish")))
    topic(
        sns,
        "cond",
        Policy=policy(
            stmt("Org", "*", "SNS:Publish", {"StringEquals": {"aws:PrincipalOrgID": "o-a"}})
        ),
    )
    topic(sns, "own", Policy=policy(stmt("Own", {"AWS": own}, "SNS:Publish")))


def test_public_publish_subscribe(session: AccountSession, sns: Any) -> None:
    make_policy_topics(sns)
    result, status = run_check(SnsPublic(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    vulnerable = {n for n, r in res.items() if not r.compliant}
    assert vulnerable == {"pub", "sub", "wild"}
    assert "SNS:Publish" in res["wild"].reason and "SNS:Subscribe" in res["wild"].reason


def test_exposed(session: AccountSession, sns: Any) -> None:
    make_policy_topics(sns)
    result, status = run_check(SnsTopicExposed(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    vulnerable = {n for n, r in res.items() if not r.compliant}
    assert vulnerable == {"pub", "sub", "wild", "read", "partner"}
    assert res["partner"].details["foreign_accounts"] == [FOREIGN]


@pytest.mark.parametrize("check", [SnsPublic, SnsTopicExposed])
def test_policy_unparseable(
    session: AccountSession, sns: Any, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    topic(sns, "broken")
    monkeypatch.setattr(SnsCollector, "attributes", lambda self, arn: {"Policy": "{not json"})
    result, status = run_check(check(), session, REGION)
    assert status is Status.VULNERABLE and "parsed" in result.resources[0].reason


@pytest.mark.parametrize("check", [SnsPublic, SnsTopicExposed])
def test_policy_clean(session: AccountSession, sns: Any, check: type) -> None:
    topic(sns, "default")
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_VULNERABLE


@pytest.mark.parametrize("check", [SnsTopicEncryption, SnsPublic, SnsTopicExposed])
def test_no_topics_and_denied(
    session: AccountSession, aws: None, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, SnsCollector, "topics", "sns")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR


@pytest.mark.parametrize("check", [SnsTopicEncryption, SnsPublic, SnsTopicExposed])
def test_attributes_denied(
    session: AccountSession, sns: Any, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    topic(sns, "t")
    deny(monkeypatch, SnsCollector, "attributes", "sns")
    result, status = run_check(check(), session, REGION)
    assert status is Status.ERROR and not result.resources
