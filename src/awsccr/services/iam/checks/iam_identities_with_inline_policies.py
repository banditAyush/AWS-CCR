"""IAM-15: IAM Identities with Inline Policies."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.iam.collector import IamCollector
from awsccr.shared.iam_policy import is_service_linked


class IamIdentitiesWithInlinePolicies(Check):
    id = "IAM-15"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        details = ctx.collector(IamCollector).authorization_details()
        entries = [
            (
                "iam-user",
                u["UserName"],
                u.get("UserId"),
                u.get("Arn"),
                u.get("Path"),
                [p["PolicyName"] for p in u.get("UserPolicyList", [])],
            )
            for u in details.users
        ]
        entries += [
            (
                "iam-group",
                g["GroupName"],
                g.get("GroupId"),
                g.get("Arn"),
                g.get("Path"),
                [p["PolicyName"] for p in g.get("GroupPolicyList", [])],
            )
            for g in details.groups
        ]
        entries += [
            (
                "iam-role",
                r["RoleName"],
                r.get("RoleId"),
                r.get("Arn"),
                r.get("Path"),
                [p["PolicyName"] for p in r.get("RolePolicyList", [])],
            )
            for r in details.roles
            if not is_service_linked(r)
        ]
        if not entries:
            result.note("No IAM users, groups or roles.")
        for rtype, name, ident, arn, path, inline in entries:
            result.add(
                ctx.resource(
                    rtype,
                    name=name,
                    id=ident or name,
                    arn=arn or "",
                    compliant=not inline,
                    reason=(
                        f"Inline policies: {', '.join(sorted(inline))}."
                        if inline
                        else "No inline policies."
                    ),
                    details={"inline_policies": sorted(inline), "path": path},
                )
            )
        return result
