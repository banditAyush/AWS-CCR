"""EKS API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class EksCollector(Collector):
    service = "eks"

    def cluster_names(self) -> list[str]:
        return self.memo("names", lambda: self.paginate("list_clusters", "clusters"))

    def cluster(self, name: str) -> dict[str, Any]:
        return self.memo(
            ("cluster", name),
            lambda: dict(self.call("describe_cluster", name=name).get("cluster", {})),
        )

    def nodegroups(self, cluster: str) -> list[dict[str, Any]]:
        def fetch() -> list[dict[str, Any]]:
            names = self.paginate("list_nodegroups", "nodegroups", clusterName=cluster)
            return [
                dict(
                    self.call("describe_nodegroup", clusterName=cluster, nodegroupName=n).get(
                        "nodegroup", {}
                    )
                )
                for n in names
            ]

        return self.memo(("nodegroups", cluster), fetch)

    def version_status(self, version: str) -> dict[str, Any]:
        """Support status of a Kubernetes version (DescribeClusterVersions)."""

        def fetch() -> dict[str, Any]:
            versions = self.paginate(
                "describe_cluster_versions", "clusterVersions", clusterVersions=[version]
            )
            return dict(versions[0]) if versions else {}

        return self.memo(("version", version), fetch)
