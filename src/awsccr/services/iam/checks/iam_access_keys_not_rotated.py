"""IAM-08: IAM Access Keys Not Rotated."""

from __future__ import annotations

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.clock import age_days
from awsccr.core.models import CheckResult
from awsccr.services.iam.collector import IamCollector
from awsccr.services.iam.common import mask_key_id, threshold


class IamAccessKeysNotRotated(Check):
    id = "IAM-08"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        iam = ctx.collector(IamCollector)
        limit = float(threshold(ctx, "access_key_max_age_days"))
        evaluated = 0
        for user in iam.authorization_details().users:
            name = user["UserName"]
            try:
                keys = iam.access_keys(name)
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            for key in keys:
                if key.get("Status") != "Active":
                    continue
                evaluated += 1
                age = age_days(key.get("CreateDate"))
                old = age is None or age > limit
                masked = mask_key_id(str(key["AccessKeyId"]))
                result.add(
                    ctx.resource(
                        "iam-access-key",
                        name=f"{name} {masked}",
                        id=f"{name}/{masked}",
                        arn=user.get("Arn", ""),
                        compliant=not old,
                        reason=(
                            f"Active key is {int(age)} days old (limit {limit:g})."
                            if age is not None
                            else "Active key with unknown creation date."
                        )
                        if old
                        else f"Key is {int(age or 0)} days old.",
                        details={
                            "user": name,
                            "access_key_id_masked": masked,
                            "create_date": key.get("CreateDate"),
                            "age_days": None if age is None else round(age, 1),
                        },
                    )
                )
        if not evaluated and not result.errors:
            result.note("No active access keys.")
        return result
