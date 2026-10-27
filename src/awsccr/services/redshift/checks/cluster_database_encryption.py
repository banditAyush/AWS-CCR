"""REDSHIFT-01: Cluster Database Encryption (CMK via KMS DescribeKey KeyManager)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.kms.collector import KmsCollector
from awsccr.services.redshift.collector import RedshiftCollector
from awsccr.services.redshift.common import Verdict, each_cluster

NO_ENCRYPTION = "No encryption present"
NOT_CMK = "Encryption present, not using CMK"


class ClusterDatabaseEncryption(Check):
    id = "REDSHIFT-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        kms = ctx.collector(KmsCollector)

        def evaluate(_: RedshiftCollector, cluster: dict[str, Any]) -> Verdict:
            key = cluster.get("KmsKeyId")
            details: dict[str, Any] = {
                "encrypted": bool(cluster.get("Encrypted")),
                "kms_key_id": key,
            }
            if not cluster.get("Encrypted"):
                details["rating_condition"] = NO_ENCRYPTION
                return False, "Cluster is not encrypted.", details
            manager = kms.describe_key(str(key)).get("KeyManager") if key else "AWS"
            details["key_manager"] = manager
            if manager == "CUSTOMER":
                return True, "Encrypted with a customer managed KMS key.", details
            details["rating_condition"] = NOT_CMK
            return False, "Encrypted with the AWS managed key, not a CMK.", details

        return each_cluster(ctx, ctx.result(), evaluate)
