"""RDS-11: RDS Instance in public subnet (owner of shared/network.py).

Vulnerable when any subnet in the instance's DB subnet group routes 0.0.0.0/0
or ::/0 to an internet gateway: RDS can place the instance in any of them.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ec2.collector import Ec2Collector
from awsccr.services.rds.common import Verdict, evaluate_each, instances, no_resources
from awsccr.shared.network import RouteIndex


class RdsInstanceInPublicSubnet(Check):
    id = "RDS-11"

    def run(self, ctx: CheckContext) -> CheckResult:
        items = instances(ctx)
        index = RouteIndex(ctx.collector(Ec2Collector).route_tables()) if items else None

        def evaluate(inst: dict[str, Any]) -> Verdict:
            group = inst.get("DBSubnetGroup") or {}
            vpc = group.get("VpcId")
            subnets = [s["SubnetIdentifier"] for s in group.get("Subnets", [])]
            public = {
                s: routes for s in subnets if index and (routes := index.public_routes(s, vpc))
            }
            details = {
                "vpc_id": vpc,
                "subnet_group": group.get("DBSubnetGroupName"),
                "subnets": subnets,
                "public_subnets": public,
                "publicly_accessible": bool(inst.get("PubliclyAccessible")),
            }
            if public:
                return False, f"Subnet group has public subnet(s): {', '.join(public)}.", details
            if not subnets:
                return True, "No DB subnet group (not in a VPC).", details
            return True, "All subnets in the subnet group are private.", details

        result = evaluate_each(ctx, ctx.result(), items, evaluate)
        no_resources(result)
        return result
