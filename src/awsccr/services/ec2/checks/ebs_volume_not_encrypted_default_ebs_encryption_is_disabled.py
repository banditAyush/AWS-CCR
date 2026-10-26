"""EC2-02: EBS Volume Not Encrypted /Default EBS encryption is disabled."""

from __future__ import annotations

from awsccr.core.aws_helpers import AwsCallError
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

        volumes = ec2.volumes()
        instance_names: dict[str, str] = {}
        if any(vol.get("Attachments") for vol in volumes):
            # Readability only: name volumes after their instance. A failure is not an error.
            try:
                instance_names = {
                    i["InstanceId"]: name_from_tags(i.get("Tags"), i["InstanceId"])
                    for i in ec2.instances()
                }
            except AwsCallError as exc:
                result.note(f"Instance names unavailable ({exc.code}); volumes show IDs only.")
        for vol in volumes:
            vid = vol["VolumeId"]
            encrypted = bool(vol.get("Encrypted"))
            attachments = vol.get("Attachments", [])
            instance_ids = sorted(a["InstanceId"] for a in attachments if a.get("InstanceId"))
            attached = [instance_names.get(i, i) for i in instance_ids]
            name = name_from_tags(vol.get("Tags"), vid)
            if name == vid and attached:
                name = f"{vid} ({', '.join(attached)})"
            result.add(
                ctx.resource(
                    "ebs-volume",
                    name=name,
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
                        "attached_instance_ids": instance_ids,
                        "attached_instances": attached,
                    },
                )
            )
        return result
