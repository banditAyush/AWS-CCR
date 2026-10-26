"""IAM-14: Unused IAM Groups."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.iam.collector import IamCollector


class UnusedIamGroups(Check):
    id = "IAM-14"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        details = ctx.collector(IamCollector).authorization_details()
        members: dict[str, list[str]] = {}
        for user in details.users:
            for g in user.get("GroupList", []):
                members.setdefault(g, []).append(user["UserName"])
        if not details.groups:
            result.note("No IAM groups.")
        for group in details.groups:
            name = group["GroupName"]
            users = sorted(members.get(name, []))
            result.add(
                ctx.resource(
                    "iam-group",
                    name=name,
                    id=group.get("GroupId", name),
                    arn=group.get("Arn", ""),
                    compliant=bool(users),
                    reason=f"{len(users)} member(s)." if users else "Group has no members.",
                    details={"members": users},
                )
            )
        return result
