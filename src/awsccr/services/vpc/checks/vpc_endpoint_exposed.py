"""VPC-06: VPC Endpoint Exposed.

Exposed when the endpoint policy allows Principal "*" without any condition,
or names principals in another account (the remark's cross-account case) (D-043).
"""

from __future__ import annotations

import json
from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.vpc.collector import VpcCollector
from awsccr.shared.aws_resources import name_from_tags
from awsccr.shared.resource_policy import findings


class VpcEndpointExposed(Check):
    id = "VPC-06"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        endpoints = ctx.collector(VpcCollector).endpoints()
        if not endpoints:
            result.note("No VPC endpoints in this region.")
        for ep in endpoints:
            eid = ep["VpcEndpointId"]
            text = ep.get("PolicyDocument")
            details: dict[str, Any] = {
                "service": ep.get("ServiceName"),
                "type": ep.get("VpcEndpointType"),
                "vpc_id": ep.get("VpcId"),
                "has_policy": bool(text),
            }
            if not text:
                compliant, reason = True, "Endpoint type has no endpoint policy."
            else:
                try:
                    doc = json.loads(text)
                except ValueError:
                    doc = None
                public, foreign = findings(doc, ctx.account_id)
                details.update(unconditional_public_statements=public, foreign_accounts=foreign)
                parts = []
                if public:
                    parts.append(f"allows Principal * without conditions ({', '.join(public)})")
                if foreign:
                    parts.append(f"grants other accounts: {', '.join(foreign)}")
                compliant = not parts
                reason = (
                    "Endpoint policy " + "; ".join(parts) + "."
                    if parts
                    else "Endpoint policy restricts principals or uses conditions."
                )
            result.add(
                ctx.resource(
                    "vpc-endpoint",
                    name=name_from_tags(ep.get("Tags"), eid),
                    id=eid,
                    arn=ctx.arn("ec2", f"vpc-endpoint/{eid}"),
                    compliant=compliant,
                    reason=reason,
                    details=details,
                )
            )
        return result
