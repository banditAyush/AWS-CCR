"""R53-01: DNS Query Logging is disabled.

Public zones: a Route 53 query logging configuration for the zone. Private
zones (no public query logging): every associated VPC has an ACTIVE Resolver
query logging association in the VPC's region.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.r53.collector import R53Collector, zone_id
from awsccr.services.r53.common import Verdict, each_zone, is_private


class DnsQueryLoggingIsDisabled(Check):
    id = "R53-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(r53: R53Collector, zone: dict[str, Any]) -> Verdict:
            zid = zone_id(zone)
            if not is_private(zone):
                configs = r53.query_logging_configs().get(zid, [])
                groups = {"log_groups": [c.get("CloudWatchLogsLogGroupArn") for c in configs]}
                if configs:
                    return True, "Public DNS query logging is enabled.", groups
                return False, "Public DNS query logging is not configured.", groups
            vpcs = list(r53.hosted_zone(zid).get("VPCs", []))
            unlogged: list[str] = []
            for vpc in vpcs:
                regional = ctx.collector(R53Collector, region=str(vpc["VPCRegion"]))
                assocs = regional.resolver_query_log_associations().get(str(vpc["VPCId"]), [])
                if not any(a.get("Status") == "ACTIVE" for a in assocs):
                    unlogged.append(f"{vpc['VPCId']} ({vpc['VPCRegion']})")
            details: dict[str, Any] = {
                "vpcs": [f"{v['VPCId']} ({v['VPCRegion']})" for v in vpcs],
                "vpcs_without_resolver_query_logging": unlogged,
            }
            if not vpcs:
                return True, "Private zone is not associated with any VPC.", details
            if unlogged:
                return (
                    False,
                    f"Resolver query logging is not active for VPC(s): {', '.join(unlogged)}.",
                    details,
                )
            return True, "Resolver query logging is active for every associated VPC.", details

        return each_zone(ctx, ctx.result(), evaluate)
