"""EC2-03: AMI Publicly Accessible."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ec2.collector import Ec2Collector


class AmiPubliclyAccessible(Check):
    id = "EC2-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        ec2 = ctx.collector(Ec2Collector)
        ctx.add_evidence(
            result, "image_block_public_access_state", ec2.image_block_public_access_state
        )
        images = ec2.own_images()
        if not images:
            result.note("No AMIs owned by the account in this region.")
        for image in images:
            iid = image["ImageId"]
            public = bool(image.get("Public"))
            ebs = [m["Ebs"] for m in image.get("BlockDeviceMappings", []) if "Ebs" in m]
            encrypted = bool(ebs) and all(e.get("Encrypted") for e in ebs)
            if public:
                reason = f"AMI is public; {'encrypted' if encrypted else 'NOT fully encrypted'}."
            else:
                reason = "AMI is not public."
            result.add(
                ctx.resource(
                    "ami",
                    name=image.get("Name") or iid,
                    id=iid,
                    arn=ctx.arn("ec2", f"image/{iid}", account=False),
                    compliant=not public,
                    reason=reason,
                    details={
                        "public": public,
                        "encrypted": encrypted,
                        "ebs_snapshot_ids": [e.get("SnapshotId") for e in ebs],
                        "state": image.get("State"),
                        "creation_date": image.get("CreationDate"),
                    },
                )
            )
        return result
