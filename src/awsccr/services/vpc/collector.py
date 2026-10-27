"""VPC API access (EC2 API, regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class VpcCollector(Collector):
    service = "ec2"

    def vpcs(self) -> list[dict[str, Any]]:
        return self.memo("vpcs", lambda: self.paginate("describe_vpcs", "Vpcs"))

    def network_acls(self) -> list[dict[str, Any]]:
        return self.memo(
            "network_acls", lambda: self.paginate("describe_network_acls", "NetworkAcls")
        )

    def flow_logs(self) -> list[dict[str, Any]]:
        return self.memo("flow_logs", lambda: self.paginate("describe_flow_logs", "FlowLogs"))

    def peering_connections(self) -> list[dict[str, Any]]:
        return self.memo(
            "peering",
            lambda: self.paginate("describe_vpc_peering_connections", "VpcPeeringConnections"),
        )

    def endpoints(self) -> list[dict[str, Any]]:
        return self.memo(
            "endpoints", lambda: self.paginate("describe_vpc_endpoints", "VpcEndpoints")
        )
