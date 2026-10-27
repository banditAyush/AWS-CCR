"""AWS Network Firewall API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class NetworkFirewallCollector(Collector):
    service = "network-firewall"

    def firewall_list(self) -> list[dict[str, Any]]:
        """Firewall metadata (name, ARN, transit gateway attachment)."""
        return self.memo("firewall_list", lambda: self.paginate("list_firewalls", "Firewalls"))

    def firewall(self, arn: str) -> dict[str, Any]:
        """DescribeFirewall ``Firewall`` (VpcId, DeleteProtection, ...)."""
        return self.memo(
            ("firewall", arn),
            lambda: dict(self.call("describe_firewall", FirewallArn=arn).get("Firewall") or {}),
        )

    def vpc_endpoint_association_arns(self) -> list[str]:
        """Firewall endpoints placed in other VPCs (VPC endpoint associations)."""
        return self.memo(
            "vea_arns",
            lambda: [
                str(a["VpcEndpointAssociationArn"])
                for a in self.paginate("list_vpc_endpoint_associations", "VpcEndpointAssociations")
            ],
        )

    def vpc_endpoint_association(self, arn: str) -> dict[str, Any]:
        return self.memo(
            ("vea", arn),
            lambda: dict(
                self.call("describe_vpc_endpoint_association", VpcEndpointAssociationArn=arn).get(
                    "VpcEndpointAssociation"
                )
                or {}
            ),
        )
