"""IAM collector: only attached AWS-managed policies are fetched (D-085)."""

from __future__ import annotations

from typing import Any

import boto3
import pytest

from awsccr.core import aws_helpers
from awsccr.core.aws_helpers import CALL_LOG, AccessDenied
from awsccr.core.collector import CollectorCache
from awsccr.core.session import AccountSession
from awsccr.services.iam.collector import IamCollector

ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
READ_ONLY = "arn:aws:iam::aws:policy/ReadOnlyAccess"


@pytest.fixture(autouse=True)
def _managed_policies(monkeypatch: pytest.MonkeyPatch) -> None:
    """moto loads AWS-managed policies only when asked (before the mock starts)."""
    monkeypatch.setenv("MOTO_IAM_LOAD_MANAGED_POLICIES", "true")


def collector(session: AccountSession) -> IamCollector:
    return CollectorCache().get(IamCollector, session, "us-east-1")


def test_only_attached_aws_policies(session: AccountSession) -> None:
    iam = boto3.client("iam")
    iam.create_user(UserName="alice")
    iam.attach_user_policy(UserName="alice", PolicyArn=ADMIN)
    iam.create_group(GroupName="readers")
    iam.attach_group_policy(GroupName="readers", PolicyArn=READ_ONLY)

    details = collector(session).authorization_details()
    assert set(details.policy_documents) == {ADMIN, READ_ONLY}
    assert details.policy_documents[ADMIN]["Statement"][0]["Action"] == "*"
    (source,) = details.user_policies(details.users[0])
    assert source.document == details.policy_documents[ADMIN]
    ops = [c["operation"] for c in CALL_LOG.take()[0]]
    assert ops.count("GetAccountAuthorizationDetails") == 1
    assert ops.count("GetPolicyVersion") == 2


def test_no_aws_policies_no_extra_calls(session: AccountSession) -> None:
    boto3.client("iam").create_user(UserName="bob")
    assert collector(session).authorization_details().policy_documents == {}
    ops = {c["operation"] for c in CALL_LOG.take()[0]}
    assert ops == {"GetAccountAuthorizationDetails"}


def test_falls_back_to_full_fetch_when_denied(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    iam = boto3.client("iam")
    iam.create_user(UserName="alice")
    iam.attach_user_policy(UserName="alice", PolicyArn=ADMIN)
    real = aws_helpers.paginate

    def denied(client: Any, method: str, key: str, **kw: Any) -> list[Any]:
        if method == "list_policies":
            raise AccessDenied("iam", "ListPolicies", "AccessDenied", "not allowed")
        return real(client, method, key, **kw)

    monkeypatch.setattr(aws_helpers, "paginate", denied)
    details = collector(session).authorization_details()
    assert details.policy_documents[ADMIN]["Statement"][0]["Action"] == "*"
    assert len(details.policy_documents) > 2  # the full fetch includes every AWS policy
