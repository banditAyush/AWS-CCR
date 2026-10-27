"""CFN-02: Termination Protection not enabled (root stacks; nested stacks inherit it)."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.cfn.collector import CloudFormationCollector


class TerminationProtectionNotEnabled(Check):
    id = "CFN-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        roots = [
            s for s in ctx.collector(CloudFormationCollector).stacks() if not s.get("ParentId")
        ]
        if not roots:
            result.note("No CloudFormation root stacks in this region.")
        for stack in roots:
            on = bool(stack.get("EnableTerminationProtection"))
            result.add(
                ctx.resource(
                    "cloudformation-stack",
                    name=str(stack["StackName"]),
                    id=str(stack.get("StackId", stack["StackName"])),
                    arn=str(stack.get("StackId", "")),
                    compliant=on,
                    reason=f"Termination protection is {'enabled' if on else 'disabled'}.",
                    details={"termination_protection": on, "status": stack.get("StackStatus")},
                )
            )
        return result
