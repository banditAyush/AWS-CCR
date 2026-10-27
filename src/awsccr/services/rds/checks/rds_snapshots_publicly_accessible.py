"""RDS-03: RDS Snapshots Publicly Accessible (manual instance and cluster snapshots)."""

from __future__ import annotations

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.rds.collector import RdsCollector
from awsccr.services.rds.common import in_scope


class RdsSnapshotsPubliclyAccessible(Check):
    id = "RDS-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        rds = ctx.collector(RdsCollector)
        result.note("Only manual snapshots can be shared; automated snapshots are not listed.")
        items = [
            (
                "rds-snapshot",
                s,
                s["DBSnapshotIdentifier"],
                s.get("DBSnapshotArn", ""),
                s.get("Encrypted"),
                rds.snapshot_restore_accounts,
            )
            for s in rds.snapshots()
            if s.get("SnapshotType") == "manual" and in_scope(s)
        ] + [
            (
                "rds-cluster-snapshot",
                s,
                s["DBClusterSnapshotIdentifier"],
                s.get("DBClusterSnapshotArn", ""),
                s.get("StorageEncrypted"),
                rds.cluster_snapshot_restore_accounts,
            )
            for s in rds.cluster_snapshots()
            if s.get("SnapshotType") == "manual" and in_scope(s)
        ]
        for rtype, snap, sid, arn, encrypted, restore in items:
            try:
                accounts = restore(sid)
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            public = "all" in accounts
            condition = "Snapshot is Encrypted" if encrypted else "Snapshot Not Encrypted"
            result.add(
                ctx.resource(
                    rtype,
                    name=sid,
                    id=sid,
                    arn=arn,
                    compliant=not public,
                    reason=(
                        f"Snapshot is public; {'encrypted' if encrypted else 'NOT encrypted'}."
                        if public
                        else "Snapshot is not public."
                    ),
                    details={
                        "public": public,
                        "shared_with_accounts": sorted(a for a in accounts if a != "all"),
                        "encrypted": bool(encrypted),
                        "rating_condition": condition if public else None,
                        "source": snap.get("DBInstanceIdentifier")
                        or snap.get("DBClusterIdentifier"),
                    },
                )
            )
        if not result.resources and not result.errors:
            result.note("No manual RDS snapshots in this region.")
        return result
