"""IAM-16: Permissions Not Assigned Through Groups."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.iam.collector import IamCollector


class PermissionsNotAssignedThroughGroups(Check):
    id = "IAM-16"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        details = ctx.collector(IamCollector).authorization_details()
        if not details.users:
            result.note("No IAM users.")
        for user in details.users:
            inline = sorted(p["PolicyName"] for p in user.get("UserPolicyList", []))
            managed = sorted(p["PolicyName"] for p in user.get("AttachedManagedPolicies", []))
            direct = inline + managed
            result.add(
                ctx.resource(
                    "iam-user",
                    name=user["UserName"],
                    id=user.get("UserId", user["UserName"]),
                    arn=user.get("Arn", ""),
                    compliant=not direct,
                    reason=(
                        f"Policies attached directly to the user: {', '.join(direct)}."
                        if direct
                        else "Permissions only through groups."
                    ),
                    details={
                        "direct_inline_policies": inline,
                        "direct_managed_policies": managed,
                        "groups": user.get("GroupList", []),
                    },
                )
            )
        result.evidence["users_evaluated"] = len(details.users)
        return result
