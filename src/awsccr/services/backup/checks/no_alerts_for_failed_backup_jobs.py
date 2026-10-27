"""BACKUP-03: No alerts for failed Backup Jobs.

A vault is compliant when failed backup jobs raise an alert, either through
vault notifications (BACKUP_JOB_COMPLETED, which carries the FAILED state, or
the legacy BACKUP_JOB_FAILED event) or through an enabled EventBridge rule on
the default bus that matches failed "Backup Job State Change" events for the
vault and has at least one target. Rules whose pattern cannot be read as a
simple match are not counted (the reviewer sees them in evidence).
"""

from __future__ import annotations

import json
from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.backup.collector import BackupCollector
from awsccr.services.backup.common import Verdict
from awsccr.services.backup.vaults import evaluate_vaults
from awsccr.shared.iam_policy import as_list

FAILURE_EVENTS = {"BACKUP_JOB_COMPLETED", "BACKUP_JOB_FAILED"}
DETAIL_TYPE = "Backup Job State Change"


def _allows(pattern: Any, value: str) -> bool | None:
    """Whether a simple pattern field allows ``value``; None when it is not simple."""
    if pattern is None:
        return True
    values = as_list(pattern)
    if all(isinstance(v, str) for v in values):
        return value in values
    return None


def rule_vaults(rule: dict[str, Any]) -> list[str] | None:
    """Vault names a rule alerts on for failed jobs (["*"] = all), or None if it does not."""
    if rule.get("State") != "ENABLED" or not rule.get("EventPattern"):
        return None
    try:
        pattern = json.loads(str(rule["EventPattern"]))
    except ValueError:
        return None
    if not isinstance(pattern, dict) or "source" not in pattern:
        return None
    if _allows(pattern["source"], "aws.backup") is not True:
        return None
    if _allows(pattern.get("detail-type"), DETAIL_TYPE) is not True:
        return None
    detail = pattern.get("detail") or {}
    if not isinstance(detail, dict) or _allows(detail.get("state"), "FAILED") is not True:
        return None
    vaults = detail.get("backupVaultName")
    if vaults is None:
        return ["*"]
    names = as_list(vaults)
    return [str(v) for v in names] if all(isinstance(v, str) for v in names) else None


def alerting_rules(backup: BackupCollector) -> dict[str, list[str]]:
    """Rule name -> vault names, for rules that alert on failed jobs and have targets."""
    out: dict[str, list[str]] = {}
    for rule in backup.event_rules():
        vaults = rule_vaults(rule)
        if vaults is not None and backup.rule_targets(str(rule["Name"])):
            out[str(rule["Name"])] = vaults
    return out


class NoAlertsForFailedBackupJobs(Check):
    id = "BACKUP-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(backup: BackupCollector, vault: dict[str, Any]) -> Verdict:
            name = str(vault["BackupVaultName"])
            notif = backup.vault_notifications(name)
            details: dict[str, Any] = {"vault_notifications": notif}
            events = set((notif or {}).get("events") or [])
            if notif and notif.get("sns_topic_arn") and events & FAILURE_EVENTS:
                return True, "Vault notifications alert on backup job failures.", details
            rules = alerting_rules(backup)
            covering = sorted(r for r, vs in rules.items() if "*" in vs or name in vs)
            details["eventbridge_rules"] = covering
            if covering:
                return (
                    True,
                    "EventBridge rule(s) alert on failed backup jobs: " + ", ".join(covering) + ".",
                    details,
                )
            what = (
                "Vault notifications do not include backup job completion/failure events"
                if notif
                else "No vault notifications"
            )
            return False, f"{what}, and no EventBridge rule alerts on failed jobs.", details

        result = evaluate_vaults(ctx, evaluate)
        if result.vulnerable_resources:
            result.note(
                "EventBridge rules on custom buses, in other accounts or with complex "
                "patterns are not counted; verify them manually if used."
            )
        return result
