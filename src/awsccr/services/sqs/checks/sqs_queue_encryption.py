"""SQS-01: SQS Queue Encryption.

Compliant only with SSE-KMS using a customer managed key. SSE-SQS or the AWS
managed key (alias/aws/sqs) is "Encryption present, not using CMK"; neither is
"No encryption present".
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.sqs.common import Verdict, each_queue
from awsccr.shared.kms_keys import CUSTOMER, key_manager

NO_ENCRYPTION = "No encryption present"
NOT_CMK = "Encryption present, not using CMK"


class SqsQueueEncryption(Check):
    id = "SQS-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(attrs: dict[str, str]) -> Verdict:
            key_id = attrs.get("KmsMasterKeyId") or None
            sse_sqs = str(attrs.get("SqsManagedSseEnabled", "")).lower() == "true"
            details: dict[str, Any] = {"kms_key_id": key_id, "sqs_managed_sse": sse_sqs}
            if key_id:
                manager = key_manager(ctx, key_id)
                details["key_manager"] = manager
                if manager == CUSTOMER:
                    return True, "Encrypted with SSE-KMS using a customer managed key.", details
                details["rating_condition"] = NOT_CMK
                return False, "Encrypted with SSE-KMS using an AWS managed key.", details
            if sse_sqs:
                details["rating_condition"] = NOT_CMK
                return False, "Encrypted with SSE-SQS (SQS owned keys), not a CMK.", details
            details["rating_condition"] = NO_ENCRYPTION
            return False, "Server-side encryption is not enabled.", details

        return each_queue(ctx, evaluate)
