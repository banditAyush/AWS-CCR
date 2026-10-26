"""IAM-03: Root Account Access Keys Present."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.iam.collector import IamCollector


class RootAccountAccessKeysPresent(Check):
    id = "IAM-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        iam = ctx.collector(IamCollector)
        present = int(iam.account_summary().get("AccountAccessKeysPresent", 0)) > 0
        details: dict[str, object] = {"account_access_keys_present": present}

        def key_usage() -> dict[str, str | None]:
            # Evidence only (D-026): which keys are active and when they were last used.
            row = iam.root_report_row() or {}
            return {k: v for k, v in row.items() if k.startswith("access_key")}

        ctx.add_evidence(result, "root_access_key_usage", key_usage)
        usage = result.evidence["root_access_key_usage"]
        if "unavailable" not in usage:
            details.update(usage)
        result.add(
            ctx.resource(
                "root-account",
                name="root",
                id=f"{ctx.account_id}:root",
                arn=f"arn:{ctx.partition}:iam::{ctx.account_id}:root",
                compliant=not present,
                reason=(
                    "Root account has access keys."
                    if present
                    else "Root account has no access keys."
                ),
                details=details,
            )
        )
        return result
