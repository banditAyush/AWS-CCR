"""EC2-11: Unverified AMI in Use."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ec2.collector import Ec2Collector

VERIFIED_OWNER_ALIASES = frozenset({"amazon", "aws-marketplace"})


class UnverifiedAmiInUse(Check):
    id = "EC2-11"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        ec2 = ctx.collector(Ec2Collector)
        users: dict[str, list[str]] = {}
        for inst in ec2.active_instances():
            if inst.get("ImageId"):
                users.setdefault(inst["ImageId"], []).append(inst["InstanceId"])
        if not users:
            result.note("No running or stopped instances in this region.")
            return result
        result.note(
            "Verified means owned by this account or published under the 'amazon' or "
            "'aws-marketplace' owner alias; any other owner, or an AMI that can no longer "
            "be described, is reported as unverified."
        )
        images = ec2.images_by_id(list(users))
        for image_id in sorted(users):
            image = images.get(image_id)
            if image is None:
                verified = False
                reason = "AMI not found (deregistered or no longer shared); origin unknown."
                details: dict[str, object] = {"found": False}
            else:
                owner = image.get("OwnerId")
                alias = image.get("ImageOwnerAlias")
                verified = owner == ctx.account_id or alias in VERIFIED_OWNER_ALIASES
                reason = (
                    "AMI owned by this account."
                    if owner == ctx.account_id
                    else f"AMI published by verified owner alias '{alias}'."
                    if verified
                    else f"AMI owned by another account ({owner}) without a verified owner alias."
                )
                details = {
                    "found": True,
                    "owner_id": owner,
                    "owner_alias": alias,
                    "image_name": image.get("Name"),
                    "public": image.get("Public"),
                    "deprecation_time": image.get("DeprecationTime"),
                }
            name = (image or {}).get("Name") or image_id
            result.add(
                ctx.resource(
                    "ami",
                    name=name,
                    id=image_id,
                    arn=ctx.arn("ec2", f"image/{image_id}", account=False),
                    compliant=verified,
                    reason=reason,
                    details={**details, "used_by_instance_ids": sorted(users[image_id])},
                )
            )
        return result
