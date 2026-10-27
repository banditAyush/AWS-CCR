"""Permissions of a service role (owner: IAM-05; reused by LAMBDA-02, EKS-05, CFN-01).

A role is vulnerable when it is an administrator (AdministratorAccess or "*"
on "*") or has any IAM-05 permissive statement (service wildcard or NotAction
on all resources) (D-045).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.aws_helpers import NotFound
from awsccr.core.base_check import CheckContext
from awsccr.services.iam.collector import IamCollector
from awsccr.shared.iam_policy import admin_sources, permissive_by_source


def evaluate_role(ctx: CheckContext, role_arn: str) -> tuple[bool, str, dict[str, Any]]:
    """(compliant, reason, details) for one role ARN.

    Raises NotFound when the role is not in this account, so the caller records
    an error instead of a clean result.
    """
    # IAM is global: share one collector (home region) across regional tasks.
    details = ctx.collector(IamCollector, ctx.home_region).authorization_details()
    role = details.role_by_arn(role_arn)
    if role is None:
        raise NotFound(
            "iam",
            "GetAccountAuthorizationDetails",
            "RoleNotFound",
            f"role {role_arn} is not in this account",
        )
    sources = details.role_policies(role)
    admin = [s.label() for s in admin_sources(sources)]
    permissive = sorted({f["name"] for f in permissive_by_source(sources)})
    missing = details.missing_documents(sources)
    info: dict[str, Any] = {
        "role_name": role.get("RoleName"),
        "role_arn": role_arn,
        "admin_policies": admin,
        "permissive_policies": permissive,
        "policies": [s.as_dict() for s in sources],
        "unreadable_managed_policies": missing,
    }
    if admin:
        return (
            False,
            f"Role {role['RoleName']} has administrator access ({', '.join(admin)}).",
            info,
        )
    if permissive:
        return (
            False,
            f"Role {role['RoleName']} has overly permissive policies: {', '.join(permissive)}.",
            info,
        )
    reason = f"Role {role['RoleName']} has no administrator or wildcard permissions."
    if missing:
        reason += f" {len(missing)} managed policy document(s) could not be read."
    return True, reason, info
