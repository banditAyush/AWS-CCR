"""RDS-13: RDS Log Exports Disabled (CloudWatch Logs exports)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.rds.common import (
    Verdict,
    evaluate_each,
    instances_and_clusters,
    no_resources,
)


def verdict(item: dict[str, Any]) -> Verdict:
    exports = list(item.get("EnabledCloudwatchLogsExports") or [])
    details = {"log_exports": exports}
    if exports:
        return True, f"Exporting logs: {', '.join(exports)}.", details
    return False, "No logs exported to CloudWatch Logs.", details


class RdsLogExportsDisabled(Check):
    id = "RDS-13"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = evaluate_each(ctx, ctx.result(), instances_and_clusters(ctx), verdict)
        no_resources(result, "RDS DB instances or clusters")
        return result
