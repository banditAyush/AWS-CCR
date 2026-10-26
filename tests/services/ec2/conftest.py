"""EC2 test fixtures. moto lacks three evidence-only calls; they are stubbed."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.services.ec2.collector import Ec2Collector

REGION = "us-east-1"


@pytest.fixture(autouse=True)
def _stub_unimplemented(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        Ec2Collector, "snapshot_block_public_access_state", lambda self: "unblocked"
    )
    monkeypatch.setattr(Ec2Collector, "image_block_public_access_state", lambda self: "unblocked")
    monkeypatch.setattr(
        Ec2Collector, "instance_metadata_defaults", lambda self: {"HttpTokens": "no-preference"}
    )


@pytest.fixture
def ec2(aws: None) -> Any:
    return boto3.client("ec2", region_name=REGION)


@pytest.fixture
def ami(ec2: Any) -> str:
    image: str = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    return image


def launch(ec2: Any, ami: str, **kwargs: Any) -> str:
    resp = ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, **kwargs)
    iid: str = resp["Instances"][0]["InstanceId"]
    return iid
