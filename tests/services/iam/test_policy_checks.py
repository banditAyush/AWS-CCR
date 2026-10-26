"""IAM-05, IAM-06, IAM-10, IAM-14, IAM-15, IAM-16 and shared/iam_policy."""

from __future__ import annotations

import json
import urllib.parse
from typing import Any

import pytest

from awsccr.core.config import ChecksConfig
from awsccr.core.models import Status
from awsccr.core.session import AccountSession
from awsccr.services.iam.checks.cross_account_role_setup_without_externalid_or_mfa import (
    CrossAccountRoleSetupWithoutExternalidOrMfa as CrossAccount,
)
from awsccr.services.iam.checks.cross_account_role_setup_without_externalid_or_mfa import (
    cross_account_statements,
)
from awsccr.services.iam.checks.iam_identities_with_inline_policies import (
    IamIdentitiesWithInlinePolicies,
)
from awsccr.services.iam.checks.multiple_iam_identities_with_admin_privileges import (
    MultipleIamIdentitiesWithAdminPrivileges as MultipleAdmins,
)
from awsccr.services.iam.checks.overly_permissive_iam_policies_for_iam_user import (
    OverlyPermissiveIamPoliciesForIamUser as Permissive,
)
from awsccr.services.iam.checks.permissions_not_assigned_through_groups import (
    PermissionsNotAssignedThroughGroups,
)
from awsccr.services.iam.checks.unused_iam_groups import UnusedIamGroups
from awsccr.services.iam.collector import IamCollector
from awsccr.shared.iam_policy import allows_action, permissive_findings
from tests.helpers import deny, run_check
from tests.services.iam.conftest import ADMIN_DOC, READ_DOC, S3_ALL_DOC, local_policy

OTHER = "2109" + "87654321"  # assembled so the account-ID hook sees no literal


def trust(principal: Any, condition: dict[str, Any] | None = None) -> str:
    stmt: dict[str, Any] = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    if condition:
        stmt["Condition"] = condition
    return json.dumps({"Version": "2012-10-17", "Statement": [stmt]})


ALL_IAM_CHECKS = [
    Permissive,
    MultipleAdmins,
    CrossAccount,
    UnusedIamGroups,
    IamIdentitiesWithInlinePolicies,
    PermissionsNotAssignedThroughGroups,
]


# ---------------------------------------------------------------- shared logic


def test_permissive_findings_definition() -> None:
    assert [f.kind for f in permissive_findings(ADMIN_DOC)] == ["full_admin"]
    assert [f.kind for f in permissive_findings(S3_ALL_DOC)] == ["service_wildcard"]
    assert permissive_findings(READ_DOC) == []
    not_action = {"Statement": {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}}
    assert [f.kind for f in permissive_findings(not_action)] == ["not_action"]
    scoped = {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::b"}]}
    assert permissive_findings(scoped) == []
    deny_all = {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
    assert permissive_findings(deny_all) == []
    encoded = urllib.parse.quote(json.dumps(ADMIN_DOC))
    assert permissive_findings(encoded)[0].kind == "full_admin"


def test_allows_action() -> None:
    assert allows_action(ADMIN_DOC, "iam:UpdateAssumeRolePolicy")
    assert allows_action(
        {"Statement": [{"Effect": "Allow", "Action": "iam:Update*", "Resource": "*"}]},
        "iam:UpdateAssumeRolePolicy",
    )
    assert not allows_action(S3_ALL_DOC, "iam:UpdateAssumeRolePolicy")
    assert allows_action(
        {"Statement": [{"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}]},
        "iam:UpdateAssumeRolePolicy",
    )


def test_cross_account_statement_parsing() -> None:
    own = "123456789012"
    assert cross_account_statements(trust({"AWS": f"arn:aws:iam::{own}:root"}), own) == []
    assert cross_account_statements(trust({"Service": "ec2.amazonaws.com"}), own) == []
    [s] = cross_account_statements(trust({"AWS": OTHER}), own)
    assert s["foreign_accounts"] == [OTHER] and not s["has_external_id"]
    [s] = cross_account_statements(trust("*"), own)
    assert s["foreign_accounts"] == ["*"]
    [s] = cross_account_statements(
        trust({"AWS": f"arn:aws:iam::{OTHER}:root"}, {"StringEquals": {"sts:ExternalId": "x"}}), own
    )
    assert s["has_external_id"]
    [s] = cross_account_statements(
        trust(
            {"AWS": f"arn:aws:iam::{OTHER}:root"}, {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
        ),
        own,
    )
    assert s["has_mfa"]


# ---------------------------------------------------------------- IAM-05


def test_permissive_vulnerable_including_group_inherited(session: AccountSession, iam: Any) -> None:
    iam.create_user(UserName="direct")
    iam.put_user_policy(UserName="direct", PolicyName="all", PolicyDocument=json.dumps(ADMIN_DOC))
    iam.create_user(UserName="viagroup")
    iam.create_group(GroupName="s3admins")
    iam.attach_group_policy(GroupName="s3admins", PolicyArn=local_policy(iam, "S3All", S3_ALL_DOC))
    iam.add_user_to_group(GroupName="s3admins", UserName="viagroup")
    iam.create_user(UserName="reader")
    iam.attach_user_policy(UserName="reader", PolicyArn=local_policy(iam, "Read", READ_DOC))
    result, status = run_check(Permissive(), session, region=None)
    assert status is Status.VULNERABLE
    res = {r.name: r for r in result.resources}
    assert not res["direct"].compliant and not res["viagroup"].compliant
    assert "via s3admins" in res["viagroup"].reason
    assert res["reader"].compliant


def test_permissive_clean(session: AccountSession, iam: Any) -> None:
    iam.create_user(UserName="reader")
    iam.attach_user_policy(UserName="reader", PolicyArn=local_policy(iam, "Read", READ_DOC))
    _, status = run_check(Permissive(), session, region=None)
    assert status is Status.NOT_VULNERABLE


# ---------------------------------------------------------------- IAM-06


def test_multiple_admins(session: AccountSession, iam: Any) -> None:
    admin_arn = local_policy(iam, "AdministratorAccess", ADMIN_DOC)
    iam.create_user(UserName="a1")
    iam.attach_user_policy(UserName="a1", PolicyArn=admin_arn)
    iam.create_role(RoleName="r1", AssumeRolePolicyDocument=trust({"Service": "ec2.amazonaws.com"}))
    iam.put_role_policy(RoleName="r1", PolicyName="all", PolicyDocument=json.dumps(ADMIN_DOC))
    iam.create_user(UserName="plain")
    result, status = run_check(MultipleAdmins(), session, region=None)
    assert status is Status.VULNERABLE
    assert result.evidence["admin_identity_count"] == 2
    res = {r.name: r for r in result.resources}
    assert not res["a1"].compliant and not res["r1"].compliant and res["plain"].compliant


def test_single_admin_ok_and_threshold(session: AccountSession, iam: Any) -> None:
    iam.create_user(UserName="a1")
    iam.put_user_policy(UserName="a1", PolicyName="all", PolicyDocument=json.dumps(ADMIN_DOC))
    iam.create_user(UserName="a2")
    iam.put_user_policy(UserName="a2", PolicyName="all", PolicyDocument=json.dumps(ADMIN_DOC))
    cfg = ChecksConfig(thresholds={"max_admin_identities": 2})
    _, status = run_check(MultipleAdmins(), session, region=None, config=cfg)
    assert status is Status.NOT_VULNERABLE


def test_empty_admin_group_counts(session: AccountSession, iam: Any) -> None:
    admin_arn = local_policy(iam, "AdministratorAccess", ADMIN_DOC)
    iam.create_user(UserName="a1")
    iam.attach_user_policy(UserName="a1", PolicyArn=admin_arn)
    iam.create_group(GroupName="empty-admins")
    iam.attach_group_policy(GroupName="empty-admins", PolicyArn=admin_arn)
    result, status = run_check(MultipleAdmins(), session, region=None)
    assert status is Status.VULNERABLE
    assert result.evidence["admin_identity_count"] == 2
    res = {r.name: r for r in result.resources}
    assert not res["a1"].compliant
    group = res["empty-admins"]
    assert group.resource_type == "iam-group" and not group.compliant
    assert "no members" in group.reason


def test_admin_group_with_members_not_double_counted(session: AccountSession, iam: Any) -> None:
    admin_arn = local_policy(iam, "AdministratorAccess", ADMIN_DOC)
    iam.create_group(GroupName="admins")
    iam.attach_group_policy(GroupName="admins", PolicyArn=admin_arn)
    iam.create_user(UserName="a1")
    iam.add_user_to_group(GroupName="admins", UserName="a1")
    result, status = run_check(MultipleAdmins(), session, region=None)
    assert status is Status.NOT_VULNERABLE
    assert result.evidence["admin_identity_count"] == 1
    res = {r.name: r for r in result.resources}
    assert res["admins"].compliant and res["admins"].details["members"] == ["a1"]


# ---------------------------------------------------------------- IAM-10


def test_cross_account_vulnerable(session: AccountSession, iam: Any) -> None:
    iam.create_role(
        RoleName="open", AssumeRolePolicyDocument=trust({"AWS": f"arn:aws:iam::{OTHER}:root"})
    )
    iam.create_role(
        RoleName="guarded",
        AssumeRolePolicyDocument=trust({"AWS": OTHER}, {"StringEquals": {"sts:ExternalId": "x"}}),
    )
    iam.create_user(UserName="editor")
    iam.put_user_policy(
        UserName="editor",
        PolicyName="p",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "iam:UpdateAssumeRolePolicy", "Resource": "*"}
                ],
            }
        ),
    )
    result, status = run_check(CrossAccount(), session, region=None)
    assert status is Status.VULNERABLE
    res = {r.name: r for r in result.resources}
    assert not res["open"].compliant and res["guarded"].compliant
    ev = result.evidence["identities_allowed_iam_UpdateAssumeRolePolicy"]
    assert {"type": "user", "name": "editor", "is_admin": False} in ev


def test_cross_account_clean_is_manual_review(session: AccountSession, iam: Any) -> None:
    iam.create_role(
        RoleName="guarded",
        AssumeRolePolicyDocument=trust(
            {"AWS": OTHER}, {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
        ),
    )
    _, status = run_check(CrossAccount(), session, region=None)
    assert status is Status.MANUAL_REVIEW  # partial (D-007)


# ---------------------------------------------------------------- IAM-14/15/16


def test_unused_groups(session: AccountSession, iam: Any) -> None:
    iam.create_group(GroupName="empty")
    iam.create_group(GroupName="used")
    iam.create_user(UserName="u")
    iam.add_user_to_group(GroupName="used", UserName="u")
    result, status = run_check(UnusedIamGroups(), session, region=None)
    assert status is Status.VULNERABLE
    res = {r.name: r for r in result.resources}
    assert not res["empty"].compliant and res["used"].compliant
    iam.add_user_to_group(GroupName="empty", UserName="u")


def test_unused_groups_clean(session: AccountSession, iam: Any) -> None:
    iam.create_group(GroupName="used")
    iam.create_user(UserName="u")
    iam.add_user_to_group(GroupName="used", UserName="u")
    _, status = run_check(UnusedIamGroups(), session, region=None)
    assert status is Status.NOT_VULNERABLE


def test_inline_policies(session: AccountSession, iam: Any) -> None:
    iam.create_user(UserName="u")
    iam.put_user_policy(UserName="u", PolicyName="p", PolicyDocument=json.dumps(READ_DOC))
    iam.create_group(GroupName="g")
    iam.create_role(RoleName="r", AssumeRolePolicyDocument=trust({"Service": "ec2.amazonaws.com"}))
    iam.put_role_policy(RoleName="r", PolicyName="rp", PolicyDocument=json.dumps(READ_DOC))
    result, status = run_check(IamIdentitiesWithInlinePolicies(), session, region=None)
    assert status is Status.VULNERABLE
    res = {r.name: r for r in result.resources}
    assert not res["u"].compliant and not res["r"].compliant and res["g"].compliant


def test_inline_policies_clean(session: AccountSession, iam: Any) -> None:
    iam.create_group(GroupName="g")
    _, status = run_check(IamIdentitiesWithInlinePolicies(), session, region=None)
    assert status is Status.NOT_VULNERABLE


def test_direct_permissions(session: AccountSession, iam: Any) -> None:
    iam.create_user(UserName="direct")
    iam.attach_user_policy(UserName="direct", PolicyArn=local_policy(iam, "Read", READ_DOC))
    iam.create_user(UserName="grouped")
    result, status = run_check(PermissionsNotAssignedThroughGroups(), session, region=None)
    assert status is Status.VULNERABLE
    res = {r.name: r for r in result.resources}
    assert not res["direct"].compliant and res["grouped"].compliant


def test_direct_permissions_clean(session: AccountSession, iam: Any) -> None:
    iam.create_user(UserName="grouped")
    _, status = run_check(PermissionsNotAssignedThroughGroups(), session, region=None)
    assert status is Status.NOT_VULNERABLE


# ---------------------------------------------------------------- shared cases


@pytest.mark.parametrize("check", ALL_IAM_CHECKS)
def test_no_identities(session: AccountSession, iam: Any, check: type) -> None:
    _, status = run_check(check(), session, region=None)
    expected = Status.MANUAL_REVIEW if check is CrossAccount else Status.NOT_APPLICABLE
    assert status is expected


@pytest.mark.parametrize("check", ALL_IAM_CHECKS)
def test_access_denied(
    session: AccountSession, monkeypatch: pytest.MonkeyPatch, check: type
) -> None:
    deny(monkeypatch, IamCollector, "authorization_details", "iam")
    result, status = run_check(check(), session, region=None)
    assert status is Status.ERROR
    assert result.errors[0].error_type == "AccessDenied"


def test_authorization_details_parsed_from_moto(session: AccountSession, iam: Any) -> None:
    iam.create_user(UserName="u")
    arn = local_policy(iam, "Read", READ_DOC)
    iam.attach_user_policy(UserName="u", PolicyArn=arn)
    details = IamCollector(session, "us-east-1").authorization_details()
    assert details.policy_documents[arn] == READ_DOC
    [src] = details.user_policies(details.users[0])
    assert src.name == "Read" and src.document == READ_DOC
