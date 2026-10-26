"""EC2-04: IMDSv2 not enabled."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ec2.collector import Ec2Collector
from awsccr.shared.aws_resources import name_from_tags


class Imdsv2NotEnabled(Check):
    id = "EC2-04"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        ec2 = ctx.collector(Ec2Collector)
        ctx.add_evidence(result, "instance_metadata_defaults", ec2.instance_metadata_defaults)
        instances = ec2.active_instances()
        if not instances:
            result.note("No running or stopped instances in this region.")
        for inst in instances:
            iid = inst["InstanceId"]
            opts = inst.get("MetadataOptions", {})
            tokens = opts.get("HttpTokens")
            endpoint = opts.get("HttpEndpoint")
            compliant = tokens == "required"
            if compliant:
                reason = "IMDSv2 is required (HttpTokens=required)."
            else:
                reason = f"IMDSv2 is not required (HttpTokens={tokens or 'unknown'})."
                if endpoint == "disabled":
                    reason += " The metadata endpoint is disabled."
            profile = inst.get("IamInstanceProfile") or {}
            result.add(
                ctx.resource(
                    "ec2-instance",
                    name=name_from_tags(inst.get("Tags"), iid),
                    id=iid,
                    arn=ctx.arn("ec2", f"instance/{iid}"),
                    compliant=compliant,
                    reason=reason,
                    details={
                        "http_tokens": tokens,
                        "http_endpoint": endpoint,
                        "http_put_response_hop_limit": opts.get("HttpPutResponseHopLimit"),
                        "public_ip": inst.get("PublicIpAddress"),
                        "instance_profile_arn": profile.get("Arn"),
                        "state": inst.get("State", {}).get("Name"),
                    },
                )
            )
        return result
