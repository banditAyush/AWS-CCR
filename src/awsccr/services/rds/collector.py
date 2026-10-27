"""RDS API access (regional).

The RDS API also returns Neptune (and DocumentDB) resources; Neptune has its
own catalog checks, so ``common.py`` filters it out of the RDS checks (D-041).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class RdsCollector(Collector):
    service = "rds"

    def instances(self) -> list[dict[str, Any]]:
        return self.memo("instances", lambda: self.paginate("describe_db_instances", "DBInstances"))

    def clusters(self) -> list[dict[str, Any]]:
        return self.memo("clusters", lambda: self.paginate("describe_db_clusters", "DBClusters"))

    def snapshots(self) -> list[dict[str, Any]]:
        """Manual and automated instance snapshots owned by the account."""
        return self.memo("snapshots", lambda: self.paginate("describe_db_snapshots", "DBSnapshots"))

    def cluster_snapshots(self) -> list[dict[str, Any]]:
        return self.memo(
            "cluster_snapshots",
            lambda: self.paginate("describe_db_cluster_snapshots", "DBClusterSnapshots"),
        )

    def snapshot_restore_accounts(self, snapshot_id: str) -> list[str]:
        """Accounts allowed to restore a manual snapshot ('all' means public)."""

        def fetch() -> list[str]:
            resp = self.call("describe_db_snapshot_attributes", DBSnapshotIdentifier=snapshot_id)
            attrs = resp.get("DBSnapshotAttributesResult", {}).get("DBSnapshotAttributes", [])
            return _restore_values(attrs)

        return self.memo(("snapshot_attrs", snapshot_id), fetch)

    def cluster_snapshot_restore_accounts(self, snapshot_id: str) -> list[str]:
        def fetch() -> list[str]:
            resp = self.call(
                "describe_db_cluster_snapshot_attributes", DBClusterSnapshotIdentifier=snapshot_id
            )
            result = resp.get("DBClusterSnapshotAttributesResult", {})
            return _restore_values(result.get("DBClusterSnapshotAttributes", []))

        return self.memo(("cluster_snapshot_attrs", snapshot_id), fetch)

    def parameters(self, group: str) -> dict[str, str | None]:
        """Parameter name -> value for a DB parameter group."""
        return self.memo(
            ("parameters", group),
            lambda: _values(
                self.paginate("describe_db_parameters", "Parameters", DBParameterGroupName=group)
            ),
        )

    def cluster_parameters(self, group: str) -> dict[str, str | None]:
        return self.memo(
            ("cluster_parameters", group),
            lambda: _values(
                self.paginate(
                    "describe_db_cluster_parameters",
                    "Parameters",
                    DBClusterParameterGroupName=group,
                )
            ),
        )


def _restore_values(attrs: list[dict[str, Any]]) -> list[str]:
    for attr in attrs:
        if attr.get("AttributeName") == "restore":
            return [str(v) for v in attr.get("AttributeValues", [])]
    return []


def _values(params: list[dict[str, Any]]) -> dict[str, str | None]:
    return {str(p["ParameterName"]): p.get("ParameterValue") for p in params}
