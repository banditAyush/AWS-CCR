"""ASG-01: secrets in launch template / launch configuration user data."""

from __future__ import annotations

import base64
import json
from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.asg.checks.secrets_present_in_launch_template_user_data import (
    SecretsPresentInLaunchTemplateUserData as UserData,
)
from awsccr.services.asg.collector import AsgCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
SECRET = "SuperSecretValue123"  # pragma: allowlist secret
LEAKY = f"#!/bin/bash\nexport DB_PASSWORD={SECRET}\n"
CLEAN = "#!/bin/bash\nyum -y update\n"


def b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


@pytest.fixture
def ec2(aws: None) -> Any:
    return boto3.client("ec2", region_name=REGION)


def template(ec2: Any, name: str, user_data: str) -> None:
    ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": "ami-12345678", "UserData": b64(user_data)},
    )


def test_launch_templates_and_configs(session: AccountSession, ec2: Any) -> None:
    template(ec2, "leaky", LEAKY)
    template(ec2, "clean", CLEAN)
    boto3.client("autoscaling", region_name=REGION).create_launch_configuration(
        LaunchConfigurationName="old-lc",
        ImageId="ami-12345678",
        InstanceType="t3.micro",
        UserData=LEAKY,
    )
    result, status = run_check(UserData(), session, REGION)
    assert status is Status.VULNERABLE
    res = {r.name: r for r in result.resources}
    assert not res["leaky"].compliant and not res["old-lc"].compliant
    assert res["clean"].compliant and "verify manually" in res["clean"].reason
    assert SECRET not in json.dumps([r.as_dict() for r in result.resources], default=str)


def test_clean_is_manual_review(session: AccountSession, ec2: Any) -> None:
    template(ec2, "clean", CLEAN)
    _, status = run_check(UserData(), session, REGION)
    assert status is Status.MANUAL_REVIEW


def test_none_and_denied(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch, aws: None
) -> None:
    _, status = run_check(UserData(), session, REGION)
    assert status is Status.MANUAL_REVIEW  # partial check
    deny(monkeypatch, AsgCollector, "launch_templates", "ec2")
    _, status = run_check(UserData(), session, REGION)
    assert status is Status.ERROR


def test_versions_denied_is_error(
    session: AccountSession, ec2: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    template(ec2, "leaky", LEAKY)
    deny(monkeypatch, AsgCollector, "template_versions", "ec2")
    result, status = run_check(UserData(), session, REGION)
    assert status is Status.ERROR and not result.resources
