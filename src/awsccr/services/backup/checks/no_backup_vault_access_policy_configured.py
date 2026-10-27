"""BACKUP-01: No Backup Vault Access Policy configured.

A vault is compliant when it has an access policy with a Deny statement that
covers recovery point deletion (backup:DeleteRecoveryPoint). A vault with no
policy, or with a policy that does not deny deletion, is vulnerable: the
purpose of the vault policy is to protect recovery points from deletion.
"""

from __future__ import annotations

import fnmatch
from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.backup.collector import BackupCollector
from awsccr.services.backup.common import Verdict
from awsccr.services.backup.vaults import evaluate_vaults
from awsccr.shared.iam_policy import as_list, statements

PROTECTED_ACTION = "backup:deleterecoverypoint"


def denies_deletion(doc: str) -> bool | None:
    """True if a Deny statement covers DeleteRecoveryPoint; None if unparseable."""
    try:
        stmts = statements(doc)
    except ValueError:
        return None
    for stmt in stmts:
        if stmt.get("Effect") != "Deny":
            continue
        if "NotAction" in stmt:
            excluded = [str(a).lower() for a in as_list(stmt["NotAction"])]
            if not any(fnmatch.fnmatchcase(PROTECTED_ACTION, p) for p in excluded):
                return True
            continue
        actions = [str(a).lower() for a in as_list(stmt.get("Action"))]
        if any(fnmatch.fnmatchcase(PROTECTED_ACTION, p) for p in actions):
            return True
    return False


class NoBackupVaultAccessPolicyConfigured(Check):
    id = "BACKUP-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(backup: BackupCollector, vault: dict[str, Any]) -> Verdict:
            policy = backup.vault_access_policy(str(vault["BackupVaultName"]))
            details: dict[str, Any] = {
                "vault_type": vault.get("VaultType"),
                "recovery_points": vault.get("NumberOfRecoveryPoints"),
                "locked": vault.get("Locked"),
                "access_policy": policy is not None,
            }
            if policy is None:
                return False, "No vault access policy is configured.", details
            denies = denies_deletion(policy)
            details["denies_recovery_point_deletion"] = denies
            if denies:
                return True, "Vault access policy denies recovery point deletion.", details
            if denies is None:
                return False, "Vault access policy could not be parsed.", details
            return (
                False,
                "Vault access policy exists but does not deny recovery point deletion.",
                details,
            )

        return evaluate_vaults(ctx, evaluate)
