"""Backup evaluation (owner: RDS-09; reused by EFS-02 and DDB-02).

A resource counts as backed up by AWS Backup when it has a recovery point
(ListProtectedResources). Native backups (RDS automated backups, DynamoDB
PITR, EFS backup policy) are evaluated by each check; this module supplies the
AWS Backup side and the shared rating conditions (D-042).
"""

from __future__ import annotations

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.backup.collector import BackupCollector

NO_BACKUPS = "No backups or PITR"
PARTIAL = "Either backups or PITR enabled"


def aws_backup_protected(ctx: CheckContext, result: CheckResult) -> set[str] | None:
    """ARNs with AWS Backup recovery points, or None if they cannot be read.

    Reading failure is recorded as an error: the backup decision can depend on it.
    """
    try:
        resources = ctx.collector(BackupCollector).protected_resources()
    except AwsCallError as exc:
        ctx.record_error(result, exc)
        result.note("AWS Backup protected resources could not be read; only native backups used.")
        return None
    return {str(r["ResourceArn"]) for r in resources if r.get("ResourceArn")}
