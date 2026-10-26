"""IAM-05: Overly permissive IAM policies for IAM User (overlap owner)."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.iam.collector import IamCollector
from awsccr.shared.iam_policy import permissive_by_source


class OverlyPermissiveIamPoliciesForIamUser(Check):
    id = "IAM-05"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        details = ctx.collector(IamCollector).authorization_details()
        if not details.users:
            result.note("No IAM users.")
        result.note(
            "Permissive = an Allow statement on all resources with Action '*', 'service:*' "
            "or NotAction; group-inherited policies are included."
        )
        for user in details.users:
            sources = details.user_policies(user, include_groups=True)
            findings = permissive_by_source(sources)
            missing = details.missing_documents(sources)
            if findings:
                labels = sorted(
                    {
                        f["name"] + (f" (via {f['via_group']})" if f["via_group"] else "")
                        for f in findings
                    }
                )
                reason = f"Overly permissive policies: {', '.join(labels)}."
            else:
                reason = "No overly permissive statements found."
            if missing:
                reason += f" {len(missing)} managed policy document(s) could not be read."
            result.add(
                ctx.resource(
                    "iam-user",
                    name=user["UserName"],
                    id=user.get("UserId", user["UserName"]),
                    arn=user.get("Arn", ""),
                    compliant=not findings,
                    reason=reason,
                    details={
                        "permissive_policies": findings,
                        "policies": [s.as_dict() for s in sources],
                        "unreadable_managed_policies": missing,
                        "groups": user.get("GroupList", []),
                    },
                )
            )
        return result
