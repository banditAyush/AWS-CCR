"""CFN-01 stack roles and CFN-02 termination protection."""

from __future__ import annotations

import json
from typing import Any

import boto3
import pytest

from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.cfn.checks.stack_iam_role_overly_permissive import (
    StackIamRoleOverlyPermissive as StackRole,
)
from awsccr.services.cfn.checks.termination_protection_not_enabled import (
    TerminationProtectionNotEnabled as Protection,
)
from awsccr.services.cfn.collector import CloudFormationCollector
from tests.helpers import deny, run_check

REGION = "us-east-1"
TEMPLATE = json.dumps({"Resources": {"T": {"Type": "AWS::SNS::Topic"}}})
TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "cloudformation.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


@pytest.fixture
def cfn(aws: None) -> Any:
    return boto3.client("cloudformation", region_name=REGION)


@pytest.fixture
def iam(aws: None) -> Any:
    return boto3.client("iam", region_name=REGION)


def role(iam: Any, name: str, action: str) -> str:
    arn: str = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(TRUST))["Role"][
        "Arn"
    ]
    iam.put_role_policy(
        RoleName=name,
        PolicyName="p",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}],
            }
        ),
    )
    return arn


def by_name(result: Any) -> dict[str, Any]:
    return {r.name: r for r in result.resources}


def test_stack_roles(session: AccountSession, cfn: Any, iam: Any) -> None:
    cfn.create_stack(StackName="admin", TemplateBody=TEMPLATE, RoleARN=role(iam, "cfn-admin", "*"))
    cfn.create_stack(
        StackName="tidy", TemplateBody=TEMPLATE, RoleARN=role(iam, "cfn-tidy", "sns:CreateTopic")
    )
    cfn.create_stack(StackName="norole", TemplateBody=TEMPLATE)
    iam.create_user(UserName="deployer")
    iam.put_user_policy(
        UserName="deployer",
        PolicyName="p",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}],
            }
        ),
    )
    result, status = run_check(StackRole(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert (
        not res["admin"].compliant
        and res["admin"].details["rating_condition"] == "PassRole attached to user"
    )
    assert res["tidy"].compliant and "norole" not in res
    assert result.evidence["users_allowed_iam_PassRole"] == ["deployer"]


def test_stack_roles_clean_and_none(session: AccountSession, cfn: Any, iam: Any) -> None:
    cfn.create_stack(StackName="norole", TemplateBody=TEMPLATE)
    _, status = run_check(StackRole(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    cfn.create_stack(
        StackName="tidy", TemplateBody=TEMPLATE, RoleARN=role(iam, "cfn-tidy", "sns:CreateTopic")
    )
    _, status = run_check(StackRole(), session, REGION)
    assert status is Status.NOT_VULNERABLE


def test_termination_protection(session: AccountSession, cfn: Any) -> None:
    cfn.create_stack(StackName="guarded", TemplateBody=TEMPLATE, EnableTerminationProtection=True)
    cfn.create_stack(StackName="open", TemplateBody=TEMPLATE)
    result, status = run_check(Protection(), session, REGION)
    assert status is Status.VULNERABLE
    res = by_name(result)
    assert res["guarded"].compliant and not res["open"].compliant


def test_termination_protection_clean(session: AccountSession, cfn: Any) -> None:
    cfn.create_stack(StackName="guarded", TemplateBody=TEMPLATE, EnableTerminationProtection=True)
    _, status = run_check(Protection(), session, REGION)
    assert status is Status.NOT_VULNERABLE


@pytest.mark.parametrize("check", [StackRole, Protection])
def test_none_and_denied(
    session: AccountSession, check: type, monkeypatch: pytest.MonkeyPatch, aws: None
) -> None:
    _, status = run_check(check(), session, REGION)
    assert status is Status.NOT_APPLICABLE
    deny(monkeypatch, CloudFormationCollector, "stacks", "cloudformation")
    _, status = run_check(check(), session, REGION)
    assert status is Status.ERROR
