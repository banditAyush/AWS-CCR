"""EC2-10: Instance Termination Protection Disabled."""

from __future__ import annotations

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ec2.collector import Ec2Collector
from awsccr.shared.aws_resources import name_from_tags, tag_value


class InstanceTerminationProtectionDisabled(Check):
    id = "EC2-10"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        ec2 = ctx.collector(Ec2Collector)
        instances = ec2.active_instances()
        if not instances:
            result.note("No running or stopped instances in this region.")
        for inst in instances:
            iid = inst["InstanceId"]
            try:
                attr = ec2.instance_attribute(iid, "disableApiTermination")
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            protected = bool((attr.get("DisableApiTermination") or {}).get("Value"))
            asg = tag_value(inst.get("Tags"), "aws:autoscaling:groupName")
            spot = inst.get("InstanceLifecycle") == "spot"
            reason = (
                "Termination protection is enabled."
                if protected
                else ("Termination protection is disabled.")
            )
            if not protected and spot:
                reason += " Spot instance (termination protection cannot be enabled)."
            if not protected and asg:
                reason += f" Managed by Auto Scaling group '{asg}'."
            result.add(
                ctx.resource(
                    "ec2-instance",
                    name=name_from_tags(inst.get("Tags"), iid),
                    id=iid,
                    arn=ctx.arn("ec2", f"instance/{iid}"),
                    compliant=protected,
                    reason=reason,
                    details={
                        "disable_api_termination": protected,
                        "instance_lifecycle": inst.get("InstanceLifecycle", "on-demand"),
                        "auto_scaling_group": asg,
                        "state": inst.get("State", {}).get("Name"),
                    },
                )
            )
        return result
