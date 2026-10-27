"""Route 53 API access (global; the collector lives in the home region).

Resolver query logging (``route53resolver``) is regional: use a collector
created for the VPC's region (``ctx.collector(R53Collector, region=...)``).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


def zone_id(zone: dict[str, Any] | str) -> str:
    raw = zone if isinstance(zone, str) else str(zone["Id"])
    return raw.rsplit("/", 1)[-1]


class R53Collector(Collector):
    service = "route53"

    def hosted_zones(self) -> list[dict[str, Any]]:
        return self.memo("zones", lambda: self.paginate("list_hosted_zones", "HostedZones"))

    def hosted_zone(self, zid: str) -> dict[str, Any]:
        """GetHostedZone: HostedZone, DelegationSet (public) and VPCs (private)."""
        return self.memo(("zone", zid), lambda: dict(self.call("get_hosted_zone", Id=zid)))

    def query_logging_configs(self) -> dict[str, list[dict[str, Any]]]:
        """Hosted zone ID -> its public DNS query logging configurations."""

        def fetch() -> dict[str, list[dict[str, Any]]]:
            out: dict[str, list[dict[str, Any]]] = {}
            for cfg in self.paginate("list_query_logging_configs", "QueryLoggingConfigs"):
                out.setdefault(zone_id(str(cfg["HostedZoneId"])), []).append(cfg)
            return out

        return self.memo("query_logging", fetch)

    def dnssec(self, zid: str) -> dict[str, Any]:
        return self.memo(("dnssec", zid), lambda: dict(self.call("get_dnssec", HostedZoneId=zid)))

    def record_sets(self, zid: str) -> list[dict[str, Any]]:
        return self.memo(
            ("records", zid),
            lambda: self.paginate(
                "list_resource_record_sets", "ResourceRecordSets", HostedZoneId=zid
            ),
        )

    def resolver_query_log_associations(self) -> dict[str, list[dict[str, Any]]]:
        """VPC ID -> Resolver query logging associations in this collector's region."""

        def fetch() -> dict[str, list[dict[str, Any]]]:
            out: dict[str, list[dict[str, Any]]] = {}
            for assoc in self.paginate(
                "list_resolver_query_log_config_associations",
                "ResolverQueryLogConfigAssociations",
                service="route53resolver",
            ):
                out.setdefault(str(assoc.get("ResourceId")), []).append(assoc)
            return out

        return self.memo("resolver_assocs", fetch)
