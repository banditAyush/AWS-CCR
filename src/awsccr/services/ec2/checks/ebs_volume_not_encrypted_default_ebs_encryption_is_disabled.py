"""EC2-02: EBS Volume Not Encrypted /Default EBS encryption is disabled."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ec2.collector import Ec2Collector
from awsccr.shared.aws_resources import name_from_tags


class EbsVolumeNotEncryptedDefaultEbsEncryptionIsDisabled(Check):
    id = "EC2-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        ec2 = ctx.collector(Ec2Collector)

        default_on = ec2.ebs_encryption_by_default()
        result.add(
            ctx.resource(
                "ebs-encryption-by-default",
                name="EBS encryption by default",
                id=f"{ctx.account_id}:{ctx.region}:ebs-encryption-by-default",
                compliant=default_on,
                reason=(
                    "EBS encryption by default is enabled."
                    if default_on
                    else "EBS encryption by default is disabled for the region."
                ),
                details={"ebs_encryption_by_default": default_on},
            )
        )

        for vol in ec2.volumes():
            vid = vol["VolumeId"]
            encrypted = bool(vol.get("Encrypted"))
            attachments = vol.get("Attachments", [])
            result.add(
                ctx.resource(
                    "ebs-volume",
                    name=name_from_tags(vol.get("Tags"), vid),
                    id=vid,
                    arn=ctx.arn("ec2", f"volume/{vid}"),
                    compliant=encrypted,
                    reason="Volume is encrypted." if encrypted else "Volume is not encrypted.",
                    details={
                        "encrypted": encrypted,
                        "kms_key_id": vol.get("KmsKeyId"),
                        "state": vol.get("State"),
                        "size_gib": vol.get("Size"),
                        "volume_type": vol.get("VolumeType"),
                        "attached_instance_ids": sorted(
                            a["InstanceId"] for a in attachments if a.get("InstanceId")
                        ),
                    },
                )
            )
        return result
