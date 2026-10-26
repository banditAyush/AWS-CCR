"""IAM-10: Cross-account Role setup without ExternalID or MFA (partial).

The remark requires that iam:UpdateAssumeRolePolicy is denied to users other
than IAM admins; identities allowed that action are attached as evidence for
manual follow-up.
"""

from __future__ import annotations

import re
from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.iam.collector import IamCollector
from awsccr.shared.iam_policy import (
    admin_sources,
    allows_action,
    as_list,
    is_service_linked,
    statements,
)

ACCOUNT_IN_ARN = re.compile(r"^arn:[^:]+:(?:iam|sts)::(\d{12}):")
BARE_ACCOUNT = re.compile(r"^\d{12}$")
ASSUME_ACTIONS = ("sts:assumerole", "sts:*", "*")
SAFE_CONDITION_KEYS = {"sts:externalid", "aws:multifactorauthpresent", "aws:multifactorauthage"}


def principal_account(principal: str) -> str | None:
    """Account of an AWS principal, '*' for everyone, or None if unrecognised."""
    if principal == "*":
        return "*"
    if BARE_ACCOUNT.match(principal):
        return principal
    m = ACCOUNT_IN_ARN.match(principal)
    return m.group(1) if m else None


def condition_keys(stmt: dict[str, Any]) -> set[str]:
    keys: set[str] = set()
    for block in (stmt.get("Condition") or {}).values():
        if isinstance(block, dict):
            keys.update(k.lower() for k in block)
    return keys


def cross_account_statements(doc: Any, own_account: str) -> list[dict[str, Any]]:
    """Allow statements letting another account (or anyone) assume the role."""
    out = []
    for i, stmt in enumerate(statements(doc)):
        if stmt.get("Effect") != "Allow":
            continue
        actions = [str(a).lower() for a in as_list(stmt.get("Action"))]
        if not any(a in ASSUME_ACTIONS for a in actions):
            continue
        principal = stmt.get("Principal")
        aws = ["*"] if principal == "*" else as_list((principal or {}).get("AWS"))
        foreign = sorted(
            {acct for p in aws if (acct := principal_account(str(p))) and acct != own_account}
        )
        if not foreign:
            continue
        keys = condition_keys(stmt)
        out.append(
            {
                "statement_index": i,
                "sid": stmt.get("Sid"),
                "foreign_principals": [str(p) for p in aws],
                "foreign_accounts": foreign,
                "condition_keys": sorted(keys),
                "has_external_id": "sts:externalid" in keys,
                "has_mfa": bool(keys & {"aws:multifactorauthpresent", "aws:multifactorauthage"}),
            }
        )
    return out


class CrossAccountRoleSetupWithoutExternalidOrMfa(Check):
    id = "IAM-10"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        details = ctx.collector(IamCollector).authorization_details()
        own = ctx.account_id

        can_update: list[dict[str, Any]] = []
        for user in details.users:
            srcs = details.user_policies(user)
            if any(allows_action(s.document, "iam:UpdateAssumeRolePolicy") for s in srcs):
                can_update.append(
                    {
                        "type": "user",
                        "name": user["UserName"],
                        "is_admin": bool(admin_sources(srcs)),
                    }
                )
        for role in details.roles:
            if is_service_linked(role):
                continue
            srcs = details.role_policies(role)
            if any(allows_action(s.document, "iam:UpdateAssumeRolePolicy") for s in srcs):
                can_update.append(
                    {
                        "type": "role",
                        "name": role["RoleName"],
                        "is_admin": bool(admin_sources(srcs)),
                    }
                )
        result.evidence["identities_allowed_iam_UpdateAssumeRolePolicy"] = can_update
        result.note(
            "Manual follow-up: iam:UpdateAssumeRolePolicy must be denied to identities other "
            "than IAM admins; see evidence 'identities_allowed_iam_UpdateAssumeRolePolicy'."
        )

        cross_roles = 0
        customer_roles = [r for r in details.roles if not is_service_linked(r)]
        result.evidence["roles_evaluated"] = len(customer_roles)
        for role in customer_roles:
            stmts = cross_account_statements(role.get("AssumeRolePolicyDocument"), own)
            if not stmts:
                continue
            cross_roles += 1
            unprotected = [s for s in stmts if not (s["has_external_id"] or s["has_mfa"])]
            accounts = sorted({a for s in unprotected for a in s["foreign_accounts"]})
            result.add(
                ctx.resource(
                    "iam-role",
                    name=role["RoleName"],
                    id=role.get("RoleId", role["RoleName"]),
                    arn=role.get("Arn", ""),
                    compliant=not unprotected,
                    reason=(
                        f"Trusts {', '.join(accounts)} without sts:ExternalId or MFA condition."
                        if unprotected
                        else "Cross-account trust requires ExternalId or MFA."
                    ),
                    details={
                        "cross_account_statements": stmts,
                        "is_admin_role": bool(admin_sources(details.role_policies(role))),
                        "role_last_used": role.get("RoleLastUsed"),
                    },
                )
            )
        if not cross_roles:
            result.note("No roles trust another account.")
        return result
