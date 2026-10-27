"""EFS-02: Backup Disabled (owner RDS-09, shared/backups.py).

The EFS automatic backup policy (AWS Backup default plan) is the native
backup: ENABLED is compliant. Otherwise the file system is vulnerable and the
rating condition depends on whether AWS Backup holds recovery points for it
(another backup plan), as for RDS-09 (D-042).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.backup.common import Verdict, evaluate_items, no_resources
from awsccr.services.efs.collector import EfsCollector
from awsccr.services.efs.common import fs_ident
from awsccr.shared.backups import NO_BACKUPS, PARTIAL, aws_backup_protected


class BackupDisabled(Check):
    id = "EFS-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        efs = ctx.collector(EfsCollector)
        fs_list = efs.file_systems()
        protected = aws_backup_protected(ctx, result) if fs_list else set()

        def evaluate(fs: dict[str, Any]) -> Verdict:
            status = efs.backup_policy_status(str(fs["FileSystemId"]))
            arn = fs.get("FileSystemArn")
            in_backup = None if protected is None else arn in protected
            details: dict[str, Any] = {
                "backup_policy_status": status,
                "aws_backup_recovery_points": in_backup,
            }
            if status == "ENABLED":
                return True, "Automatic backups (EFS backup policy) are enabled.", details
            details["rating_condition"] = PARTIAL if in_backup else NO_BACKUPS
            extra = "; AWS Backup has recovery points" if in_backup else ""
            state = (status or "not configured").lower()
            return False, f"Automatic backups are {state}{extra}.", details

        evaluate_items(ctx, result, "efs-file-system", fs_list, fs_ident, evaluate)
        return no_resources(result, "EFS file systems")
