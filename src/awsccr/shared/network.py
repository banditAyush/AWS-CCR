"""Subnet reachability from route tables (owner: RDS-11; reused by VPC and others).

A subnet is public when its route table (explicit association, otherwise the
VPC's main table) has a route to an internet gateway for 0.0.0.0/0 or ::/0.
"""

from __future__ import annotations

from typing import Any

DEFAULT_ROUTES = ("DestinationCidrBlock", "DestinationIpv6CidrBlock")
ANY = {"0.0.0.0/0", "::/0"}


def internet_routes(table: dict[str, Any]) -> list[str]:
    """Default routes in a table that point at an internet gateway."""
    out = []
    for route in table.get("Routes", []):
        gateway = str(route.get("GatewayId") or "")
        dest = route.get("DestinationCidrBlock") or route.get("DestinationIpv6CidrBlock")
        if dest in ANY and gateway.startswith("igw-") and route.get("State") != "blackhole":
            out.append(f"{dest} -> {gateway}")
    return out


class RouteIndex:
    """Which route table applies to each subnet."""

    def __init__(self, tables: list[dict[str, Any]]) -> None:
        self.by_subnet: dict[str, dict[str, Any]] = {}
        self.main_by_vpc: dict[str, dict[str, Any]] = {}
        for table in tables:
            for assoc in table.get("Associations", []):
                if assoc.get("Main"):
                    self.main_by_vpc[str(table.get("VpcId"))] = table
                elif assoc.get("SubnetId"):
                    self.by_subnet[str(assoc["SubnetId"])] = table

    def table_for(self, subnet_id: str, vpc_id: str | None) -> dict[str, Any] | None:
        return self.by_subnet.get(subnet_id) or self.main_by_vpc.get(str(vpc_id))

    def public_routes(self, subnet_id: str, vpc_id: str | None) -> list[str]:
        table = self.table_for(subnet_id, vpc_id)
        return internet_routes(table) if table else []
