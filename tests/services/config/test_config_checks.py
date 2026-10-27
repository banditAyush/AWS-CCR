"""CONFIG-01 recorder enabled and CONFIG-02 global resource types."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.config.checks.config_not_enabled import ConfigNotEnabled
from awsccr.services.config.checks.global_resources_not_enabled import (
    GlobalResourcesNotEnabled,
    missing_global_types,
)
from awsccr.services.config.collector import ConfigCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
ROLE = "arn:aws:iam::123456789012:role/config"


@pytest.fixture
def config(aws: None) -> Any:
    return boto3.client("config", region_name=REGION)


def setup(
    config: Any, *, global_types: bool = True, start: bool = True, channel: bool = True
) -> None:
    config.put_configuration_recorder(
        ConfigurationRecorder={
            "name": "default",
            "roleARN": ROLE,
            "recordingGroup": {"allSupported": True, "includeGlobalResourceTypes": global_types},
        }
    )
    if channel:
        boto3.client("s3", region_name=REGION).create_bucket(Bucket="config-bucket")
        config.put_delivery_channel(
            DeliveryChannel={"name": "default", "s3BucketName": "config-bucket"}
        )
    if start and channel:
        config.start_configuration_recorder(ConfigurationRecorderName="default")


def test_enabled(session: AccountSession, config: Any) -> None:
    setup(config)
    for check in (ConfigNotEnabled, GlobalResourcesNotEnabled):
        result, status = run_check(check(), session, REGION)
        assert status is Status.NOT_VULNERABLE, result.resources[0].reason
        assert result.resources[0].name == "default"


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"start": False}, "not recording"),
        ({"channel": False}, "no delivery channel"),
    ],
)
def test_not_enabled(
    session: AccountSession, config: Any, kwargs: dict[str, Any], expected: str
) -> None:
    setup(config, **kwargs)
    result, status = run_check(ConfigNotEnabled(), session, REGION)
    assert status is Status.VULNERABLE and expected in result.resources[0].reason


def test_no_recorder(session: AccountSession, config: Any) -> None:
    result, status = run_check(ConfigNotEnabled(), session, REGION)
    assert status is Status.VULNERABLE
    assert "no configuration recorder" in result.resources[0].reason
    assert result.resources[0].name == "AWS Config"
    result, status = run_check(GlobalResourcesNotEnabled(), session, REGION)
    assert status is Status.VULNERABLE and "No configuration recorder" in result.resources[0].reason


def test_recorder_failure(
    session: AccountSession, config: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    setup(config)
    monkeypatch.setattr(
        ConfigCollector,
        "recorder_status",
        lambda self: {"default": {"name": "default", "recording": True, "lastStatus": "FAILURE"}},
    )
    result, status = run_check(ConfigNotEnabled(), session, REGION)
    assert status is Status.VULNERABLE and "FAILURE" in result.resources[0].reason


def test_global_types_not_recorded(session: AccountSession, config: Any) -> None:
    setup(config, global_types=False)
    result, status = run_check(GlobalResourcesNotEnabled(), session, REGION)
    assert status is Status.VULNERABLE and "AWS::IAM::User" in result.resources[0].reason
    assert any("one region" in n for n in result.notes)


def test_global_types_recorder_stopped(session: AccountSession, config: Any) -> None:
    setup(config, start=False)
    result, status = run_check(GlobalResourcesNotEnabled(), session, REGION)
    assert status is Status.VULNERABLE and "not recording" in result.resources[0].reason


def test_missing_global_types_strategies() -> None:
    iam = ["AWS::IAM::User", "AWS::IAM::Group", "AWS::IAM::Role", "AWS::IAM::Policy"]
    assert missing_global_types({"allSupported": True, "includeGlobalResourceTypes": True}) == []
    assert missing_global_types({"allSupported": True}) == iam
    assert missing_global_types({"allSupported": False, "resourceTypes": iam[:2]}) == iam[2:]
    excl = {
        "recordingStrategy": {"useOnly": "EXCLUSION_BY_RESOURCE_TYPES"},
        "exclusionByResourceTypes": {"resourceTypes": ["AWS::IAM::Role"]},
    }
    assert missing_global_types(excl) == ["AWS::IAM::Role"]


@pytest.mark.parametrize("check", [ConfigNotEnabled, GlobalResourcesNotEnabled])
@pytest.mark.parametrize("method", ["recorders", "recorder_status"])
def test_denied(
    session: AccountSession, config: Any, check: type, method: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    setup(config)
    deny(monkeypatch, ConfigCollector, method, "config")
    result, status = run_check(check(), session, REGION)
    assert status is Status.ERROR and not result.resources


def test_delivery_denied(
    session: AccountSession, config: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    deny(monkeypatch, ConfigCollector, "delivery_channels", "config")
    _, status = run_check(ConfigNotEnabled(), session, REGION)
    assert status is Status.ERROR
