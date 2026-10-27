"""RDS-09: Backups Disabled (owner; shared/backups.py reused by EFS-02 and DDB-02).

Automated backups (retention > 0) include point-in-time recovery, so they are
compliant. With no automated backups, the rating condition depends on whether
AWS Backup holds recovery points for the resource.
"""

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
from awsccr.shared.backups import NO_BACKUPS, PARTIAL, aws_backup_protected


class BackupsDisabled(Check):
    id = "RDS-09"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        items = instances_and_clusters(ctx)
        protected = aws_backup_protected(ctx, result) if items else set()

        def evaluate(item: dict[str, Any]) -> Verdict:
            retention = int(item.get("BackupRetentionPeriod") or 0)
            arn = item.get("DBInstanceArn") or item.get("DBClusterArn")
            in_backup = None if protected is None else arn in protected
            details: dict[str, Any] = {
                "backup_retention_days": retention,
                "aws_backup_recovery_points": in_backup,
            }
            if retention > 0:
                return True, f"Automated backups with PITR, {retention} day(s) retention.", details
            details["rating_condition"] = PARTIAL if in_backup else NO_BACKUPS
            extra = "; AWS Backup has recovery points" if in_backup else ""
            return False, f"Automated backups (and PITR) disabled{extra}.", details

        evaluate_each(ctx, result, items, evaluate)
        no_resources(result, "RDS DB instances or clusters")
        return result
