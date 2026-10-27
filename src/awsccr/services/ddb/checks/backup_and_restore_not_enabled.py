"""DDB-02: Backup and Restore not enabled (owner RDS-09; shared/backups.py).

Compliant only with both point-in-time recovery and backups (a DynamoDB backup
from ListBackups, or AWS Backup recovery points). Only one of them is
"Either backups or PITR enabled"; neither is "No backups or PITR".
"""

from __future__ import annotations

from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ddb.collector import DynamoDbCollector
from awsccr.services.ddb.common import Verdict, each_table
from awsccr.shared.backups import NO_BACKUPS, PARTIAL, aws_backup_protected


def backup_counts(
    ctx: CheckContext, result: CheckResult, ddb: DynamoDbCollector
) -> dict[str, int] | None:
    """Available DynamoDB backups per table ARN, or None (error recorded) if unreadable."""
    try:
        backups = ddb.backups()
    except AwsCallError as exc:
        ctx.record_error(result, exc)
        result.note("DynamoDB backups could not be listed; only PITR and AWS Backup used.")
        return None
    counts: dict[str, int] = {}
    for b in backups:
        if b.get("BackupStatus", "AVAILABLE") == "AVAILABLE":
            arn = str(b.get("TableArn"))
            counts[arn] = counts.get(arn, 0) + 1
    return counts


class BackupAndRestoreNotEnabled(Check):
    id = "DDB-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        ddb = ctx.collector(DynamoDbCollector)
        names = ddb.table_names()
        protected = aws_backup_protected(ctx, result) if names else set()
        native = backup_counts(ctx, result, ddb) if names else {}

        def evaluate(table: dict[str, Any]) -> Verdict:
            arn = str(table.get("TableArn"))
            pitr_desc = ddb.continuous_backups(str(table["TableName"])).get(
                "PointInTimeRecoveryDescription", {}
            )
            pitr = pitr_desc.get("PointInTimeRecoveryStatus") == "ENABLED"
            in_backup = None if protected is None else arn in protected
            ddb_backups = None if native is None else native.get(arn, 0)
            has_backups = bool(in_backup) or bool(ddb_backups)
            details: dict[str, Any] = {
                "pitr_enabled": pitr,
                "pitr_recovery_days": pitr_desc.get("RecoveryPeriodInDays"),
                "dynamodb_backups": ddb_backups,
                "aws_backup_recovery_points": in_backup,
            }
            if pitr and has_backups:
                return True, "Point-in-time recovery enabled and backups exist.", details
            if pitr:
                details["rating_condition"] = PARTIAL
                return False, "Point-in-time recovery enabled, but no backups exist.", details
            if has_backups:
                details["rating_condition"] = PARTIAL
                return False, "Backups exist, but point-in-time recovery is disabled.", details
            details["rating_condition"] = NO_BACKUPS
            return False, "No backups and point-in-time recovery disabled.", details

        return each_table(ctx, result, evaluate, names)
