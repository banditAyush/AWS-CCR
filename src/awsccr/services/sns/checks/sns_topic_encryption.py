"""SNS-01: SNS Topic Encryption.

No ``KmsMasterKeyId``: "No encryption present". A key that resolves to an
AWS managed key (``alias/aws/sns``): "Encryption present, not using CMK".
"""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.kms.collector import KmsCollector
from awsccr.services.sns.collector import SnsCollector
from awsccr.services.sns.common import Verdict, each_topic

NO_ENCRYPTION = "No encryption present"
NOT_CMK = "Encryption present, not using CMK"
AWS_MANAGED_ALIAS = "alias/aws/"


class SnsTopicEncryption(Check):
    id = "SNS-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(sns: SnsCollector, arn: str, attrs: dict[str, str]) -> Verdict:
            key = attrs.get("KmsMasterKeyId") or ""
            if not key:
                return (
                    False,
                    "Topic is not encrypted at rest.",
                    {"kms_key": None, "rating_condition": NO_ENCRYPTION},
                )
            if AWS_MANAGED_ALIAS in key:
                manager = "AWS"
            else:
                # Key IDs and aliases resolve in the topic's account and region.
                manager = str(ctx.collector(KmsCollector).describe_key(key).get("KeyManager"))
            details = {"kms_key": key, "key_manager": manager}
            if manager != "CUSTOMER":
                details["rating_condition"] = NOT_CMK
                return False, "Topic is encrypted with an AWS managed key, not a CMK.", details
            return True, "Topic is encrypted with a customer managed KMS key.", details

        return each_topic(ctx, ctx.result(), evaluate)
