"""APPFLOW-01 flow encryption key (fixture data; moto has no AppFlow)."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.appflow.checks.flow_data_not_encrypted_using_cmk import (
    FlowDataNotEncryptedUsingCmk as Check,
)
from awsccr.services.appflow.collector import AppFlowCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"


@pytest.fixture
def install(monkeypatch: pytest.MonkeyPatch, aws: None) -> Any:
    def set_flows(flows: dict[str, str | None]) -> None:
        summaries = [
            {"flowName": n, "flowArn": f"arn:aws:appflow:us-east-1:123456789012:flow/{n}"}
            for n in flows
        ]
        monkeypatch.setattr(AppFlowCollector, "flows", lambda self: summaries)
        monkeypatch.setattr(
            AppFlowCollector,
            "flow",
            lambda self, n: {"flowName": n, **({"kmsArn": flows[n]} if flows[n] else {})},
        )

    return set_flows


def test_flows(session: AccountSession, install: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    install(
        {
            "default": None,
            "managed": "arn:aws:kms:us-east-1:123456789012:alias/aws/appflow",
            "cmk": cmk,
        }
    )
    result, status = run_check(Check(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.name: r for r in result.resources}
    assert not res["default"].compliant and "AWS managed key" in res["default"].reason
    assert not res["managed"].compliant
    assert res["cmk"].compliant and res["cmk"].arn.endswith("flow/cmk")


def test_clean(session: AccountSession, install: Any) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["Arn"]
    install({"cmk": cmk})
    _, status = run_check(Check(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_none_and_denied(session: AccountSession, install: Any, monkeypatch: Any) -> None:
    install({})
    _, status = run_check(Check(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    install({"x": None})
    deny(monkeypatch, AppFlowCollector, "flow", "appflow")
    result, status = run_check(Check(), session, REGION)
    assert status is Status.ERROR and not result.resources
    deny(monkeypatch, AppFlowCollector, "flows", "appflow")
    _, status = run_check(Check(), session, REGION)
    assert status is Status.ERROR


def test_foreign_account_key_is_customer_managed(session: AccountSession, install: Any) -> None:
    foreign = "1111" + "2222" + "3333"
    install({"x": f"arn:aws:kms:us-east-1:{foreign}:key/abc"})
    result, status = run_check(Check(), session, REGION)
    assert status is Status.NOT_VULNERABLE
    assert result.resources[0].details["key_manager"] == "CUSTOMER"
