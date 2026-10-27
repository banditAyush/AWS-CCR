"""BACKUP-02: Backup Vaults not encrypted using CMKs.

Vault encryption keys are classified with KMS DescribeKey; the default
alias/aws/backup key, an AWS owned key (EncryptionKeyType AWS_OWNED_KMS_KEY)
or a vault with no key reported is not a CMK.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.backup.collector import BackupCollector
from awsccr.services.backup.common import Verdict
from awsccr.services.backup.vaults import evaluate_vaults
from awsccr.shared.kms_keys import key_manager


class BackupVaultsNotEncryptedUsingCmks(Check):
    id = "BACKUP-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(backup: BackupCollector, vault: dict[str, Any]) -> Verdict:
            key = vault.get("EncryptionKeyArn")
            key_type = vault.get("EncryptionKeyType")
            details: dict[str, Any] = {
                "vault_type": vault.get("VaultType"),
                "encryption_key_arn": key,
                "encryption_key_type": key_type,
            }
            if key_type == "AWS_OWNED_KMS_KEY":
                return False, "Encrypted with an AWS owned key, not a CMK.", details
            if not key:
                return False, "No encryption key reported; not a CMK.", details
            manager = key_manager(ctx, str(key))
            details["key_manager"] = manager
            if manager == "CUSTOMER":
                return True, "Encrypted with a customer managed KMS key.", details
            return False, "Encrypted with the AWS managed key, not a CMK.", details

        return evaluate_vaults(ctx, evaluate)
