"""IAM-12: IAM SSH Public Keys not rotated."""

from __future__ import annotations

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.clock import age_days
from awsccr.core.models import CheckResult
from awsccr.services.iam.collector import IamCollector
from awsccr.services.iam.common import threshold


class IamSshPublicKeysNotRotated(Check):
    id = "IAM-12"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        iam = ctx.collector(IamCollector)
        limit = float(threshold(ctx, "ssh_key_max_age_days"))
        for user in iam.authorization_details().users:
            name = user["UserName"]
            try:
                keys = iam.ssh_public_keys(name)
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            for key in keys:
                if key.get("Status") != "Active":
                    continue
                kid = str(key["SSHPublicKeyId"])
                age = age_days(key.get("UploadDate"))
                old = age is None or age > limit
                result.add(
                    ctx.resource(
                        "iam-ssh-public-key",
                        name=f"{name} {kid}",
                        id=f"{name}/{kid}",
                        arn=user.get("Arn", ""),
                        compliant=not old,
                        reason=(
                            f"Active SSH key uploaded {int(age)} days ago (limit {limit:g})."
                            if old and age is not None
                            else "Active SSH key with unknown upload date."
                            if old
                            else f"SSH key uploaded {int(age or 0)} days ago."
                        ),
                        details={
                            "user": name,
                            "upload_date": key.get("UploadDate"),
                            "age_days": None if age is None else round(age, 1),
                        },
                    )
                )
        if not result.resources and not result.errors:
            result.note("No active IAM SSH public keys.")
        return result
