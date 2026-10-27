"""NFW-01: Network Firewall not enabled (contextual).

One resource per VPC. A VPC is compliant when an AWS Network Firewall has an
endpoint in it (the firewall's own VPC or a VPC endpoint association).
Otherwise it is vulnerable; when a transit-gateway-attached firewall exists
in the region the reason says so, because the VPC may be inspected centrally
(the reviewer confirms routing). Firewalls whose details cannot be read are
errors; the VPCs stay flagged (never assumed protected).
"""

from __future__ import annotations

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.backup.common import labelled
from awsccr.services.nfw.collector import NetworkFirewallCollector
from awsccr.services.vpc.collector import VpcCollector
from awsccr.shared.aws_resources import name_from_tags


class NetworkFirewallNotEnabled(Check):
    id = "NFW-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        vpcs = ctx.collector(VpcCollector).vpcs()
        if not vpcs:
            result.note("No VPCs in this region.")
            return result
        nfw = ctx.collector(NetworkFirewallCollector)
        protecting: dict[str, list[str]] = {}
        tgw_firewalls: list[str] = []
        for meta in nfw.firewall_list():
            arn = str(meta["FirewallArn"])
            name = str(meta.get("FirewallName") or arn)
            try:
                fw = nfw.firewall(arn)
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            if fw.get("VpcId"):
                protecting.setdefault(str(fw["VpcId"]), []).append(name)
            if fw.get("TransitGatewayId") or meta.get("TransitGatewayAttachmentId"):
                tgw_firewalls.append(name)
        for vea_arn in nfw.vpc_endpoint_association_arns():
            try:
                vea = nfw.vpc_endpoint_association(vea_arn)
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            if vea.get("VpcId"):
                fw_name = str(vea.get("FirewallArn", "")).rsplit("/", 1)[-1]
                protecting.setdefault(str(vea["VpcId"]), []).append(fw_name)
        for vpc in vpcs:
            vpc_id = str(vpc["VpcId"])
            names = sorted(set(protecting.get(vpc_id, [])))
            if names:
                reason = "Network Firewall endpoint(s) in this VPC: " + ", ".join(names) + "."
            elif tgw_firewalls:
                reason = (
                    "No Network Firewall endpoint in this VPC; transit gateway firewall(s) "
                    f"{', '.join(sorted(tgw_firewalls))} exist in the region (verify routing)."
                )
            else:
                reason = "No Network Firewall endpoint in this VPC."
            result.add(
                ctx.resource(
                    "vpc",
                    name=labelled(name_from_tags(vpc.get("Tags"), ""), vpc_id),
                    id=vpc_id,
                    arn=ctx.arn("ec2", f"vpc/{vpc_id}"),
                    compliant=bool(names),
                    reason=reason,
                    details={
                        "is_default": vpc.get("IsDefault"),
                        "firewalls": names,
                        "transit_gateway_firewalls": sorted(tgw_firewalls),
                    },
                )
            )
        result.note(
            "Contextual: VPCs inspected by a central firewall (transit gateway, another "
            "account or a third-party appliance) must be confirmed by the reviewer."
        )
        return result
