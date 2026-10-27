"""Redshift (provisioned clusters) API access (regional). Serverless is not covered."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class RedshiftCollector(Collector):
    service = "redshift"

    def clusters(self) -> list[dict[str, Any]]:
        return self.memo("clusters", lambda: self.paginate("describe_clusters", "Clusters"))

    def parameters(self, group: str) -> dict[str, str | None]:
        return self.memo(
            ("params", group),
            lambda: {
                str(p["ParameterName"]): p.get("ParameterValue")
                for p in self.paginate(
                    "describe_cluster_parameters", "Parameters", ParameterGroupName=group
                )
            },
        )

    def logging_status(self, cluster_id: str) -> dict[str, Any]:
        return self.memo(
            ("logging", cluster_id),
            lambda: dict(self.call("describe_logging_status", ClusterIdentifier=cluster_id)),
        )
