"""IAM-09: Account with unused credentials enabled."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.clock import age_days
from awsccr.core.models import CheckResult
from awsccr.services.iam.collector import IamCollector
from awsccr.services.iam.common import is_true, threshold, unused_summary


class AccountWithUnusedCredentialsEnabled(Check):
    id = "IAM-09"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        iam = ctx.collector(IamCollector)
        limit = float(threshold(ctx, "unused_credentials_days"))
        rows = iam.user_report_rows()
        if not rows:
            result.note("No IAM users.")
        result.note("Never-used credentials count as unused regardless of creation date.")
        for row in rows:
            name = row["user"]
            unused: list[str] = []
            created = row.get("user_creation_time")
            if is_true(row.get("password_enabled")):
                days = age_days(row.get("password_last_used"))
                if days is None or days > limit:
                    since = unused_summary(row.get("password_last_used"), created)
                    unused.append(f"password ({since})")
            for n in (1, 2):
                if is_true(row.get(f"access_key_{n}_active")):
                    field = f"access_key_{n}_last_used_date"
                    days = age_days(row.get(field))
                    if days is None or days > limit:
                        since = unused_summary(
                            row.get(field), row.get(f"access_key_{n}_last_rotated")
                        )
                        unused.append(f"access key {n} ({since})")
            enabled = is_true(row.get("password_enabled")) or any(
                is_true(row.get(f"access_key_{n}_active")) for n in (1, 2)
            )
            if not enabled:
                reason = "No enabled credentials."
            elif unused:
                reason = (
                    f"Enabled but not used in the last {limit:g} days: " + "; ".join(unused) + "."
                )
            else:
                reason = "All enabled credentials used recently."
            result.add(
                ctx.resource(
                    "iam-user",
                    name=name,
                    id=name,
                    arn=row.get("arn", ""),
                    compliant=not unused,
                    reason=reason,
                    details={
                        "unused_credentials": unused,
                        "password_enabled": is_true(row.get("password_enabled")),
                        "password_last_used": row.get("password_last_used"),
                        "access_key_1_active": is_true(row.get("access_key_1_active")),
                        "access_key_1_last_used_date": row.get("access_key_1_last_used_date"),
                        "access_key_2_active": is_true(row.get("access_key_2_active")),
                        "access_key_2_last_used_date": row.get("access_key_2_last_used_date"),
                        "user_creation_time": row.get("user_creation_time"),
                        "threshold_days": limit,
                    },
                )
            )
        return result
