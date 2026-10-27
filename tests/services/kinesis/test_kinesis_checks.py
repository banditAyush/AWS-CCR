"""KINESIS-01 Firehose server-side encryption."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.kinesis.checks.firehose_delivery_stream_server_side_encryption import (
    FirehoseDeliveryStreamServerSideEncryption as Sse,
)
from awsccr.services.kinesis.collector import FirehoseCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
S3 = {"RoleARN": "arn:aws:iam::123456789012:role/fh", "BucketARN": "arn:aws:s3:::bucket"}


@pytest.fixture
def fh(aws: None) -> Any:
    return boto3.client("firehose", region_name=REGION)


def stream(fh: Any, name: str, **kw: Any) -> None:
    fh.create_delivery_stream(DeliveryStreamName=name, ExtendedS3DestinationConfiguration=S3, **kw)


def test_direct_put(session: AccountSession, fh: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    stream(fh, "plain")
    stream(fh, "owned", DeliveryStreamEncryptionConfigurationInput={"KeyType": "AWS_OWNED_CMK"})
    stream(
        fh,
        "cmk",
        DeliveryStreamEncryptionConfigurationInput={
            "KeyType": "CUSTOMER_MANAGED_CMK",
            "KeyARN": cmk,
        },
    )
    # moto does not report Status; set it as AWS does for encrypted streams.
    original = FirehoseCollector.stream

    def with_status(self: FirehoseCollector, name: str) -> dict[str, Any]:
        desc = dict(original(self, name))
        sse = desc.get("DeliveryStreamEncryptionConfiguration")
        if sse and "KeyType" in sse:
            desc["DeliveryStreamEncryptionConfiguration"] = {**sse, "Status": "ENABLED"}
        return desc

    monkeypatch.setattr(FirehoseCollector, "stream", with_status)
    result, status = run_check(Sse(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.name: r for r in result.resources}
    assert res["plain"].details["rating_condition"] == "No encryption present"
    assert res["owned"].details["rating_condition"] == "Encryption present, not using CMK"
    assert res["cmk"].compliant
    assert res["cmk"].arn.endswith("deliverystream/cmk")


def fixture_streams(monkeypatch: pytest.MonkeyPatch, streams: dict[str, dict[str, Any]]) -> None:
    monkeypatch.setattr(FirehoseCollector, "stream_names", lambda self: list(streams))
    monkeypatch.setattr(FirehoseCollector, "stream", lambda self, n: streams[n])


def test_kinesis_source(
    session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    kin = boto3.client("kinesis", region_name=REGION)
    kin.create_stream(StreamName="enc", ShardCount=1)
    kin.start_stream_encryption(StreamName="enc", EncryptionType="KMS", KeyId="alias/aws/kinesis")
    kin.create_stream(StreamName="raw", ShardCount=1)
    base = "arn:aws:kinesis:us-east-1:123456789012:stream/"

    def src(name: str) -> dict[str, Any]:
        return {
            "DeliveryStreamARN": f"arn:aws:firehose:us-east-1:123456789012:deliverystream/{name}",
            "DeliveryStreamType": "KinesisStreamAsSource",
            "Source": {"KinesisStreamSourceDescription": {"KinesisStreamARN": base + name}},
        }

    fixture_streams(
        monkeypatch,
        {
            "enc": src("enc"),
            "raw": src("raw"),
            "msk": {"DeliveryStreamType": "MSKAsSource"},
        },
    )
    result, status = run_check(Sse(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.name: r for r in result.resources}
    assert res["enc"].details["rating_condition"] == "Encryption present, not using CMK"
    assert res["enc"].reason.startswith("Source Kinesis data stream")
    assert res["raw"].details["rating_condition"] == "No encryption present"
    assert "rating_condition" not in res["msk"].details
    assert "MSKAsSource" in res["msk"].reason


def test_clean(session: AccountSession, aws: None, monkeypatch: pytest.MonkeyPatch) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    fixture_streams(
        monkeypatch,
        {
            "cmk": {
                "DeliveryStreamType": "DirectPut",
                "DeliveryStreamEncryptionConfiguration": {
                    "KeyType": "CUSTOMER_MANAGED_CMK",
                    "KeyARN": cmk,
                    "Status": "ENABLED",
                },
            }
        },
    )
    _, status = run_check(Sse(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_none_and_denied(session: AccountSession, fh: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _, status = run_check(Sse(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    stream(fh, "plain")
    deny(monkeypatch, FirehoseCollector, "stream", "firehose")
    result, status = run_check(Sse(), session, REGION)
    assert status is Status.ERROR and not result.resources
    deny(monkeypatch, FirehoseCollector, "stream_names", "firehose")
    _, status = run_check(Sse(), session, REGION)
    assert status is Status.ERROR


def test_pagination(session: AccountSession, fh: Any) -> None:
    for i in range(3):
        stream(fh, f"s{i}")
    names = FirehoseCollector(session, REGION).stream_names()
    assert names == ["s0", "s1", "s2"]
