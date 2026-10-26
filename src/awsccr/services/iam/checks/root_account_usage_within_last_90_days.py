"""IAM-01: Root Account Usage Within Last 90 Days."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.clock import age_days
from awsccr.core.models import CheckResult
from awsccr.services.iam.collector import IamCollector
from awsccr.services.iam.common import is_true, last_used_summary, missing_data, threshold

FIELDS = ("password_last_used", "access_key_1_last_used_date", "access_key_2_last_used_date")


class RootAccountUsageWithinLast90Days(Check):
    id = "IAM-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        iam = ctx.collector(IamCollector)
        row = iam.root_report_row()
        if row is None:
            missing_data(ctx, result, "Credential report has no <root_account> row.")
            return result
        limit = float(threshold(ctx, "root_usage_days"))
        recent = {
            f: row.get(f)
            for f in FIELDS
            if (days := age_days(row.get(f))) is not None and days <= limit
        }
        reason = (
            f"Root used within the last {limit:g} days: "
            + ", ".join(f"{k}={last_used_summary(v)}" for k, v in recent.items())
            if recent
            else f"No root usage in the last {limit:g} days."
        )
        result.add(
            ctx.resource(
                "root-account",
                name="root",
                id=f"{ctx.account_id}:root",
                arn=row.get("arn", ""),
                compliant=not recent,
                reason=reason,
                details={
                    **{f: row.get(f) for f in FIELDS},
                    "mfa_active": is_true(row.get("mfa_active")),
                    "threshold_days": limit,
                },
            )
        )
        return result
