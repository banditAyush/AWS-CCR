"""DDB-01: Table encryption not using CMKs.

No SSEDescription means the AWS owned key (the default); SSE-KMS with the AWS
managed key (aws/dynamodb) is also not a CMK.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ddb.common import Verdict, each_table
from awsccr.shared.kms_keys import CUSTOMER, key_manager


class TableEncryptionNotUsingCmks(Check):
    id = "DDB-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(table: dict[str, Any]) -> Verdict:
            sse = table.get("SSEDescription") or {}
            key = sse.get("KMSMasterKeyArn")
            details: dict[str, Any] = {
                "sse_status": sse.get("Status"),
                "sse_type": sse.get("SSEType"),
                "kms_key_arn": key,
            }
            if sse.get("SSEType") != "KMS" or not key:
                details["key_manager"] = "AWS_OWNED"
                return False, "Encrypted with the AWS owned key, not a CMK.", details
            manager = key_manager(ctx, str(key))
            details["key_manager"] = manager
            if manager == CUSTOMER:
                return True, "Encrypted with a customer managed key.", details
            return False, "Encrypted with the AWS managed key (aws/dynamodb).", details

        return each_table(ctx, ctx.result(), evaluate)
