"""IAM-13: Unused Access Keys Enabled."""

from __future__ import annotations

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.clock import age_days
from awsccr.core.models import CheckResult
from awsccr.services.iam.collector import IamCollector
from awsccr.services.iam.common import (
    last_used_summary,
    mask_key_id,
    threshold,
    unused_summary,
)


class UnusedAccessKeysEnabled(Check):
    id = "IAM-13"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        iam = ctx.collector(IamCollector)
        limit = float(threshold(ctx, "unused_credentials_days"))
        for user in iam.authorization_details().users:
            name = user["UserName"]
            try:
                active = [k for k in iam.access_keys(name) if k.get("Status") == "Active"]
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            for key in active:
                masked = mask_key_id(str(key["AccessKeyId"]))
                try:
                    last = iam.access_key_last_used(str(key["AccessKeyId"]))
                except AwsCallError as exc:
                    ctx.record_error(result, exc)
                    continue
                days = age_days(last.get("LastUsedDate"))
                unused = days is None or days > limit
                result.add(
                    ctx.resource(
                        "iam-access-key",
                        name=f"{name} {masked}",
                        id=f"{name}/{masked}",
                        arn=user.get("Arn", ""),
                        compliant=not unused,
                        reason=(
                            f"Active key not used in the last {limit:g} days ("
                            f"{unused_summary(last.get('LastUsedDate'), key.get('CreateDate'))})."
                            if unused
                            else f"Last used {last_used_summary(last.get('LastUsedDate'))}."
                        ),
                        details={
                            "user": name,
                            "access_key_id_masked": masked,
                            "last_used_date": last.get("LastUsedDate"),
                            "last_used_service": last.get("ServiceName"),
                            "created": key.get("CreateDate"),
                            "active_keys_for_user": len(active),
                        },
                    )
                )
        if not result.resources and not result.errors:
            result.note("No active access keys.")
        return result
