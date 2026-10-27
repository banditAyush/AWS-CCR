"""RDS-10: RDS Instance Encryption (partial).

Unencrypted storage is "No encryption present". Encryption with the AWS
managed key (alias/aws/rds) is "Encryption present, not using CMK". The key
manager is read with KMS DescribeKey; if that fails the instance is
recorded as an error (D-041).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.kms.collector import KmsCollector
from awsccr.services.rds.common import Verdict, evaluate_each, instances, no_resources

NO_ENCRYPTION = "No encryption present"
NOT_CMK = "Encryption present, not using CMK"


class RdsInstanceEncryption(Check):
    id = "RDS-10"

    def run(self, ctx: CheckContext) -> CheckResult:
        kms = ctx.collector(KmsCollector)

        def evaluate(inst: dict[str, Any]) -> Verdict:
            key_id = inst.get("KmsKeyId")
            details: dict[str, Any] = {
                "storage_encrypted": bool(inst.get("StorageEncrypted")),
                "kms_key_id": key_id,
                "instance_class": inst.get("DBInstanceClass"),
            }
            if not inst.get("StorageEncrypted"):
                details["rating_condition"] = NO_ENCRYPTION
                return False, "Storage is not encrypted.", details
            manager = kms.describe_key(str(key_id)).get("KeyManager") if key_id else "AWS"
            details["key_manager"] = manager
            if manager == "CUSTOMER":
                return True, "Encrypted with a customer managed KMS key.", details
            details["rating_condition"] = NOT_CMK
            return False, "Encrypted with the AWS managed key, not a CMK.", details

        result = evaluate_each(ctx, ctx.result(), instances(ctx), evaluate)
        no_resources(result)
        return result
