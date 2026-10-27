"""RDS-04: RDS Snapshot encryption Disabled (instance and cluster snapshots, all types)."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.rds.collector import RdsCollector
from awsccr.services.rds.common import in_scope


class RdsSnapshotEncryptionDisabled(Check):
    id = "RDS-04"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        rds = ctx.collector(RdsCollector)
        for snap in rds.snapshots():
            if in_scope(snap):
                self._add(
                    ctx,
                    result,
                    "rds-snapshot",
                    snap,
                    snap["DBSnapshotIdentifier"],
                    snap.get("DBSnapshotArn", ""),
                    bool(snap.get("Encrypted")),
                )
        for snap in rds.cluster_snapshots():
            if in_scope(snap):
                self._add(
                    ctx,
                    result,
                    "rds-cluster-snapshot",
                    snap,
                    snap["DBClusterSnapshotIdentifier"],
                    snap.get("DBClusterSnapshotArn", ""),
                    bool(snap.get("StorageEncrypted")),
                )
        if not result.resources:
            result.note("No RDS snapshots in this region.")
        return result

    @staticmethod
    def _add(
        ctx: CheckContext,
        result: CheckResult,
        rtype: str,
        snap: dict[str, object],
        sid: str,
        arn: str,
        encrypted: bool,
    ) -> None:
        result.add(
            ctx.resource(
                rtype,
                name=sid,
                id=sid,
                arn=arn,
                compliant=encrypted,
                reason="Snapshot is encrypted." if encrypted else "Snapshot is not encrypted.",
                details={
                    "encrypted": encrypted,
                    "snapshot_type": snap.get("SnapshotType"),
                    "kms_key_id": snap.get("KmsKeyId"),
                },
            )
        )
