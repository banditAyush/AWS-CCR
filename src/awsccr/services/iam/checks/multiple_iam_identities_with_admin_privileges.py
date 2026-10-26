"""IAM-06: Multiple IAM Identities with Admin Privileges."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.iam.collector import IamCollector
from awsccr.services.iam.common import threshold
from awsccr.shared.iam_policy import PolicySource, admin_sources, is_service_linked


class MultipleIamIdentitiesWithAdminPrivileges(Check):
    id = "IAM-06"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        details = ctx.collector(IamCollector).authorization_details()
        limit = int(threshold(ctx, "max_admin_identities"))
        identities: list[tuple[str, dict[str, Any], list[PolicySource]]] = []
        for user in details.users:
            identities.append(("iam-user", user, details.user_policies(user, include_groups=True)))
        for role in details.roles:
            if not is_service_linked(role):
                identities.append(("iam-role", role, details.role_policies(role)))
        admin_groups = sorted(
            g["GroupName"] for g in details.groups if admin_sources(details.group_policies(g))
        )
        admins = [(t, ident, admin_sources(src)) for t, ident, src in identities]
        admins = [a for a in admins if a[2]]
        too_many = len(admins) > limit
        result.evidence["admin_identity_count"] = len(admins)
        result.evidence["max_admin_identities"] = limit
        result.evidence["admin_groups"] = admin_groups
        result.note(
            "Admin = AdministratorAccess or a policy allowing '*' on '*'. Users and roles are "
            "counted (users include group-inherited admin); service-linked roles are excluded."
        )
        if not identities:
            result.note("No IAM users or roles.")
        for rtype, ident, _srcs in identities:
            name = ident.get("UserName") or ident.get("RoleName") or ""
            admin = next((a for a in admins if a[1] is ident), None)
            if admin is None:
                compliant, reason = True, "Not an administrator."
            else:
                compliant = not too_many
                reason = (
                    f"Administrator via {', '.join(s.label() for s in admin[2])}; "
                    f"{len(admins)} admin identities (limit {limit})."
                )
            result.add(
                ctx.resource(
                    rtype,
                    name=name,
                    id=ident.get("UserId") or ident.get("RoleId") or name,
                    arn=ident.get("Arn", ""),
                    compliant=compliant,
                    reason=reason,
                    details={
                        "is_admin": admin is not None,
                        "admin_policies": [s.as_dict() for s in admin[2]] if admin else [],
                        "path": ident.get("Path"),
                    },
                )
            )
        return result
