"""NEPTUNE-03: Insufficient Backup Retention Period (thresholds.backup_retention_days, 7)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.neptune.common import clusters
from awsccr.services.rds.common import Verdict, evaluate_each

DEFAULT_DAYS = 7


class InsufficientBackupRetentionPeriod(Check):
    id = "NEPTUNE-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        minimum = int(ctx.threshold("backup_retention_days", DEFAULT_DAYS))

        def evaluate(cluster: dict[str, Any]) -> Verdict:
            days = int(cluster.get("BackupRetentionPeriod") or 0)
            details = {"backup_retention_days": days, "minimum_days": minimum}
            if days >= minimum:
                return True, f"Backups retained {days} day(s).", details
            return False, f"Backups retained {days} day(s), below {minimum}.", details

        result = evaluate_each(ctx, ctx.result(), clusters(ctx), evaluate)
        if not result.resources and not result.errors:
            result.note("No Neptune clusters in this region.")
        return result
