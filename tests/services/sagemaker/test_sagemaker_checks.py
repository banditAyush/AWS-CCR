"""SAGEMAKER-01..03 on notebook instances (moto) and Studio domains (fixtures)."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.sagemaker.checks.notebook_data_encryption import NotebookDataEncryption
from awsccr.services.sagemaker.checks.root_access_enabled_for_sagemaker_instances import (
    RootAccessEnabledForSagemakerInstances as RootAccess,
)
from awsccr.services.sagemaker.checks.sagemaker_instance_public_internet_acces import (
    SagemakerInstancePublicInternetAcces as Internet,
)
from awsccr.services.sagemaker.collector import SageMakerCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
ROLE = "arn:aws:iam::123456789012:role/sm"
ALL = [NotebookDataEncryption, RootAccess, Internet]


@pytest.fixture
def sm(aws: None, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(SageMakerCollector, "domains", lambda self: [])
    return boto3.client("sagemaker", region_name=REGION)


def notebook(sm: Any, name: str, **kw: Any) -> None:
    sm.create_notebook_instance(
        NotebookInstanceName=name,
        InstanceType="ml.t3.medium",
        RoleArn=ROLE,
        SubnetId="subnet-1",
        SecurityGroupIds=["sg-1"],
        **kw,
    )


def secure(sm: Any, name: str) -> None:
    cmk = boto3.client("kms", region_name=REGION).create_key()["KeyMetadata"]["KeyId"]
    notebook(sm, name, KmsKeyId=cmk, RootAccess="Disabled", DirectInternetAccess="Disabled")


def test_notebooks(session: AccountSession, sm: Any) -> None:
    secure(sm, "good")
    notebook(sm, "bad", RootAccess="Enabled", DirectInternetAccess="Enabled")
    for check in ALL:
        result, status = run_check(check(), session, REGION)
        assert status is Status.VULNERABLE, check
        res = {r.id: r for r in result.resources}
        assert res["good"].compliant and not res["bad"].compliant, check
    result, _ = run_check(NotebookDataEncryption(), session, REGION)
    bad = next(r for r in result.resources if r.id == "bad")
    assert bad.details["rating_condition"] == "Encryption present, not using CMK"


def test_notebook_aws_managed_alias(session: AccountSession, sm: Any) -> None:
    notebook(sm, "alias", KmsKeyId="alias/aws/sagemaker")
    result, status = run_check(NotebookDataEncryption(), session, REGION)
    assert status is Status.VULNERABLE and result.resources[0].details["key_manager"] == "AWS"


def test_notebooks_clean(session: AccountSession, sm: Any) -> None:
    secure(sm, "good")
    for check in ALL:
        _, status = run_check(check(), session, REGION)
        assert status is Status.NOT_VULNERABLE, check


@pytest.mark.parametrize("check", ALL)
def test_none_and_denied(
    session: AccountSession, sm: Any, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, SageMakerCollector, "notebook_instances", "sagemaker")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR


@pytest.mark.parametrize("check", ALL)
def test_describe_denied(
    session: AccountSession, sm: Any, check: type, monkeypatch: pytest.MonkeyPatch
) -> None:
    secure(sm, "good")
    deny(monkeypatch, SageMakerCollector, "notebook", "sagemaker")
    result, status = run_check(check(), session, REGION)
    assert status is Status.ERROR and not result.resources


def test_domains(session: AccountSession, sm: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    domains = {
        "d-pub": {"DomainId": "d-pub", "DomainName": "pub"},
        "d-vpc": {"DomainId": "d-vpc", "DomainName": "vpc"},
    }
    access = {"d-pub": "PublicInternetOnly", "d-vpc": "VpcOnly"}
    monkeypatch.setattr(SageMakerCollector, "domains", lambda self: list(domains.values()))
    monkeypatch.setattr(
        SageMakerCollector,
        "domain",
        lambda self, d: {"DomainId": d, "AppNetworkAccessType": access[d]},
    )
    result, status = run_check(Internet(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.id: r for r in result.resources}
    assert not res["d-pub"].compliant and res["d-pub"].name == "pub (d-pub)"
    assert res["d-vpc"].compliant
    del domains["d-pub"]
    _, status = run_check(Internet(), session, REGION)
    assert status is Status.NOT_VULNERABLE
    deny(monkeypatch, SageMakerCollector, "domains", "sagemaker")
    _, status = run_check(Internet(), session, REGION)
    assert status is Status.ERROR
