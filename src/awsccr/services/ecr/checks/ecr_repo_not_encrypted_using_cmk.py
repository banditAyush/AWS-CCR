"""ECR-03: ECR Repo Not encrypted using CMK.

AES256 is S3-managed encryption; KMS (or KMS_DSSE) with no kmsKey or the AWS
managed key (aws/ecr) is not a CMK (remark: the console shows KMS either way).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ecr.common import Verdict, each_repository
from awsccr.shared.kms_keys import CUSTOMER, key_manager


class EcrRepoNotEncryptedUsingCmk(Check):
    id = "ECR-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(repo: dict[str, Any]) -> Verdict:
            enc = repo.get("encryptionConfiguration") or {}
            kind = str(enc.get("encryptionType") or "AES256")
            key = enc.get("kmsKey") or None
            details: dict[str, Any] = {"encryption_type": kind, "kms_key": key}
            if not kind.startswith("KMS"):
                return False, "Encrypted with AES-256 (AWS owned keys), not a CMK.", details
            if not key:
                details["key_manager"] = "AWS"
                return False, f"Encrypted with {kind} using the AWS managed key.", details
            manager = key_manager(ctx, str(key))
            details["key_manager"] = manager
            if manager == CUSTOMER:
                return True, f"Encrypted with {kind} using a customer managed key.", details
            return False, f"Encrypted with {kind} using the AWS managed key.", details

        return each_repository(ctx, ctx.result(), evaluate)
