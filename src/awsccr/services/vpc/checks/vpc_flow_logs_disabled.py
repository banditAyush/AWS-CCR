"""VPC-02: VPC Flow Logs disabled (an ACTIVE flow log on the VPC itself)."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.vpc.collector import VpcCollector
from awsccr.shared.aws_resources import name_from_tags


class VpcFlowLogsDisabled(Check):
    id = "VPC-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        vpc = ctx.collector(VpcCollector)
        vpcs = vpc.vpcs()
        if not vpcs:
            result.note("No VPCs in this region.")
            return result
        logs = vpc.flow_logs()
        result.note(
            "Rating condition: confirm with the client whether another network logging "
            "service is in place. Subnet- or ENI-level flow logs do not count for the VPC."
        )
        for v in vpcs:
            vid = v["VpcId"]
            active = [
                f for f in logs if f.get("ResourceId") == vid and f.get("FlowLogStatus") == "ACTIVE"
            ]
            details = {
                "is_default_vpc": bool(v.get("IsDefault")),
                "flow_logs": [
                    {
                        "id": f.get("FlowLogId"),
                        "traffic_type": f.get("TrafficType"),
                        "destination_type": f.get("LogDestinationType"),
                        "destination": f.get("LogDestination") or f.get("LogGroupName"),
                    }
                    for f in active
                ],
            }
            types = sorted({str(f.get("TrafficType")) for f in active})
            result.add(
                ctx.resource(
                    "vpc",
                    name=name_from_tags(v.get("Tags"), vid),
                    id=vid,
                    arn=ctx.arn("ec2", f"vpc/{vid}"),
                    compliant=bool(active),
                    reason=(
                        f"Flow logs active ({', '.join(types)})."
                        if active
                        else "No active flow log for this VPC."
                    ),
                    details=details,
                )
            )
        return result
