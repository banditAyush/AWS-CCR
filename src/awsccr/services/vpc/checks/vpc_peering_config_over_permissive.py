"""VPC-03: VPC peering config over-permissive.

Least access: route tables in this region should route only the peer subnets
or hosts that need it, not the peer VPC's whole CIDR (or wider) (D-043).
"""

from __future__ import annotations

import ipaddress
from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ec2.collector import Ec2Collector
from awsccr.services.vpc.collector import VpcCollector
from awsccr.shared.aws_resources import name_from_tags


def vpc_cidrs(info: dict[str, Any]) -> list[str]:
    cidrs = [str(c["CidrBlock"]) for c in info.get("CidrBlockSet", []) if c.get("CidrBlock")]
    cidrs += [
        str(c["Ipv6CidrBlock"]) for c in info.get("Ipv6CidrBlockSet", []) if c.get("Ipv6CidrBlock")
    ]
    if info.get("CidrBlock") and info["CidrBlock"] not in cidrs:
        cidrs.append(str(info["CidrBlock"]))
    return cidrs


def covers_whole(dest: str, peer_cidrs: list[str]) -> list[str]:
    try:
        route = ipaddress.ip_network(dest, strict=False)
    except ValueError:
        return []
    out = []
    for cidr in peer_cidrs:
        peer = ipaddress.ip_network(cidr, strict=False)
        if peer.version == route.version and peer.subnet_of(route):  # type: ignore[arg-type]
            out.append(cidr)
    return out


class VpcPeeringConfigOverPermissive(Check):
    id = "VPC-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        peerings = ctx.collector(VpcCollector).peering_connections()
        if not peerings:
            result.note("No VPC peering connections in this region.")
            return result
        tables = ctx.collector(Ec2Collector).route_tables()
        for pcx in peerings:
            pid = pcx["VpcPeeringConnectionId"]
            status = pcx.get("Status", {}).get("Code")
            req, acc = pcx.get("RequesterVpcInfo", {}), pcx.get("AccepterVpcInfo", {})
            broad: list[str] = []
            routes: list[dict[str, Any]] = []
            for table in tables:
                peer = acc if table.get("VpcId") == req.get("VpcId") else req
                for route in table.get("Routes", []):
                    if route.get("VpcPeeringConnectionId") != pid:
                        continue
                    dest = route.get("DestinationCidrBlock") or route.get(
                        "DestinationIpv6CidrBlock"
                    )
                    whole = covers_whole(str(dest), vpc_cidrs(peer))
                    routes.append(
                        {
                            "route_table": table.get("RouteTableId"),
                            "destination": dest,
                            "covers_peer_vpc_cidr": whole,
                        }
                    )
                    if whole:
                        broad.append(f"{table.get('RouteTableId')}: {dest}")
            if broad:
                reason = "Routes cover the whole peer VPC: " + "; ".join(broad) + "."
            elif routes:
                reason = "Routes target specific peer subnets or hosts only."
            else:
                reason = f"No routes use this peering connection (status {status})."
            result.add(
                ctx.resource(
                    "vpc-peering-connection",
                    name=name_from_tags(pcx.get("Tags"), pid),
                    id=pid,
                    arn=ctx.arn("ec2", f"vpc-peering-connection/{pid}"),
                    compliant=not broad,
                    reason=reason,
                    details={
                        "status": status,
                        "requester": {
                            "vpc_id": req.get("VpcId"),
                            "owner": req.get("OwnerId"),
                            "region": req.get("Region"),
                            "cidrs": vpc_cidrs(req),
                        },
                        "accepter": {
                            "vpc_id": acc.get("VpcId"),
                            "owner": acc.get("OwnerId"),
                            "region": acc.get("Region"),
                            "cidrs": vpc_cidrs(acc),
                        },
                        "routes": routes,
                    },
                )
            )
        return result
