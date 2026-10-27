"""NFW-02: Deletion Protection not enabled (per firewall)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.backup.common import Ident, Verdict, evaluate_items, no_resources
from awsccr.services.nfw.collector import NetworkFirewallCollector


def ident(meta: dict[str, Any]) -> Ident:
    arn = str(meta["FirewallArn"])
    return str(meta.get("FirewallName") or arn), arn, arn


class DeletionProtectionNotEnabled(Check):
    id = "NFW-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        nfw = ctx.collector(NetworkFirewallCollector)

        def evaluate(meta: dict[str, Any]) -> Verdict:
            fw = nfw.firewall(str(meta["FirewallArn"]))
            on = bool(fw.get("DeleteProtection"))
            details = {
                "vpc_id": fw.get("VpcId"),
                "transit_gateway_id": fw.get("TransitGatewayId"),
                "delete_protection": on,
                "subnet_change_protection": fw.get("SubnetChangeProtection"),
                "firewall_policy_change_protection": fw.get("FirewallPolicyChangeProtection"),
            }
            return on, f"Deletion protection is {'enabled' if on else 'disabled'}.", details

        result = ctx.result()
        evaluate_items(ctx, result, "network-firewall", nfw.firewall_list(), ident, evaluate)
        return no_resources(result, "Network Firewall firewalls")
