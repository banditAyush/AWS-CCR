"""EC2-01: EBS Snapshot publicly accessible."""

from __future__ import annotations

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ec2.collector import Ec2Collector
from awsccr.shared.aws_resources import name_from_tags


class EbsSnapshotPubliclyAccessible(Check):
    id = "EC2-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        ec2 = ctx.collector(Ec2Collector)
        ctx.add_evidence(
            result, "snapshot_block_public_access_state", ec2.snapshot_block_public_access_state
        )
        bpa = result.evidence.get("snapshot_block_public_access_state")
        snapshots = ec2.snapshots()
        if not snapshots:
            result.note("No EBS snapshots owned by the account in this region.")
        for snap in snapshots:
            sid = snap["SnapshotId"]
            try:
                perms = ec2.snapshot_create_volume_permissions(sid)
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            public = any(p.get("Group") == "all" for p in perms)
            shared_accounts = sorted(p["UserId"] for p in perms if p.get("UserId"))
            encrypted = bool(snap.get("Encrypted"))
            if public:
                reason = (
                    f"Snapshot is public (createVolumePermission group 'all'); "
                    f"{'encrypted' if encrypted else 'NOT encrypted'}."
                )
                if isinstance(bpa, str) and bpa.startswith("block"):
                    reason += f" Account-level snapshot block public access is '{bpa}'."
            else:
                reason = "Snapshot is not public."
            result.add(
                ctx.resource(
                    "ebs-snapshot",
                    name=name_from_tags(snap.get("Tags"), sid),
                    id=sid,
                    arn=ctx.arn("ec2", f"snapshot/{sid}", account=False),
                    compliant=not public,
                    reason=reason,
                    details={
                        "encrypted": encrypted,
                        "kms_key_id": snap.get("KmsKeyId"),
                        "volume_id": snap.get("VolumeId"),
                        "volume_size_gib": snap.get("VolumeSize"),
                        "start_time": snap.get("StartTime"),
                        "public": public,
                        "shared_with_accounts": shared_accounts,
                    },
                )
            )
        return result
