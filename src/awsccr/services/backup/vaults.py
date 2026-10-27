"""Backup vault iteration shared by BACKUP-01..BACKUP-03."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.backup.collector import BackupCollector
from awsccr.services.backup.common import Ident, Verdict, evaluate_items, no_resources


def vault_ident(vault: dict[str, Any]) -> Ident:
    name = str(vault.get("BackupVaultName", ""))
    return name, name, str(vault.get("BackupVaultArn", ""))


def evaluate_vaults(
    ctx: CheckContext,
    evaluate: Callable[[BackupCollector, dict[str, Any]], Verdict],
) -> CheckResult:
    """Run ``evaluate`` on every backup vault in the region."""
    backup = ctx.collector(BackupCollector)
    result = ctx.result()
    evaluate_items(
        ctx,
        result,
        "backup-vault",
        backup.vaults(),
        vault_ident,
        lambda vault: evaluate(backup, vault),
    )
    return no_resources(result, "AWS Backup vaults")
