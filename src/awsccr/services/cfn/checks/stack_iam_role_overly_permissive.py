"""CFN-01: Stack IAM Role Overly Permissive (owner IAM-05: shared/iam_role_check.py).

Stacks with a service role are evaluated with IAM-05's role logic. The rating
condition depends on whether any IAM user may pass roles (iam:PassRole), so
the users allowed it are recorded (D-049). Stacks without a service role run
with the caller's permissions and are skipped with a note.
"""

from __future__ import annotations

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.cfn.collector import CloudFormationCollector
from awsccr.services.iam.collector import IamCollector
from awsccr.shared.iam_policy import allows_action
from awsccr.shared.iam_role_check import evaluate_role

PASSROLE = "PassRole attached to user"
NO_PASSROLE = "No PassRole attached to user "


class StackIamRoleOverlyPermissive(Check):
    id = "CFN-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        stacks = ctx.collector(CloudFormationCollector).stacks()
        with_role = [s for s in stacks if s.get("RoleARN")]
        if not with_role:
            result.note("No CloudFormation stacks with a service role in this region.")
            return result
        details = ctx.collector(IamCollector, ctx.home_region).authorization_details()
        passers = sorted(
            u["UserName"]
            for u in details.users
            if any(allows_action(s.document, "iam:PassRole") for s in details.user_policies(u))
        )
        result.evidence["users_allowed_iam_PassRole"] = passers
        for stack in with_role:
            try:
                compliant, reason, info = evaluate_role(ctx, str(stack["RoleARN"]))
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            if not compliant:
                info["rating_condition"] = PASSROLE if passers else NO_PASSROLE
            result.add(
                ctx.resource(
                    "cloudformation-stack",
                    name=str(stack["StackName"]),
                    id=str(stack.get("StackId", stack["StackName"])),
                    arn=str(stack.get("StackId", "")),
                    compliant=compliant,
                    reason=reason,
                    details=info,
                )
            )
        skipped = len(stacks) - len(with_role)
        if skipped:
            result.note(f"{skipped} stack(s) without a service role use the caller's permissions.")
        return result
