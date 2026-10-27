"""NEPTUNE-04: Database Encryption (cluster storage; CMK via KMS DescribeKey)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.kms.collector import KmsCollector
from awsccr.services.neptune.common import clusters
from awsccr.services.rds.common import Verdict, evaluate_each

NO_ENCRYPTION = "No encryption present"
NOT_CMK = "Encryption present, not using CMK"


class DatabaseEncryption(Check):
    id = "NEPTUNE-04"

    def run(self, ctx: CheckContext) -> CheckResult:
        kms = ctx.collector(KmsCollector)

        def evaluate(cluster: dict[str, Any]) -> Verdict:
            key = cluster.get("KmsKeyId")
            details: dict[str, Any] = {
                "storage_encrypted": bool(cluster.get("StorageEncrypted")),
                "kms_key_id": key,
            }
            if not cluster.get("StorageEncrypted"):
                details["rating_condition"] = NO_ENCRYPTION
                return False, "Storage is not encrypted.", details
            manager = kms.describe_key(str(key)).get("KeyManager") if key else "AWS"
            details["key_manager"] = manager
            if manager == "CUSTOMER":
                return True, "Encrypted with a customer managed KMS key.", details
            details["rating_condition"] = NOT_CMK
            return False, "Encrypted with the AWS managed key, not a CMK.", details

        result = evaluate_each(ctx, ctx.result(), clusters(ctx), evaluate)
        if not result.resources and not result.errors:
            result.note("No Neptune clusters in this region.")
        return result
