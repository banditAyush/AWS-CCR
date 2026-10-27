"""S3-07: Bucket Encryption.

Compliant only with default encryption using a customer managed KMS key.
SSE-S3, or KMS with the AWS managed key, is reported as "Encryption present,
not using CMK" (D-040).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.kms.collector import KmsCollector
from awsccr.services.s3.collector import S3Collector
from awsccr.services.s3.common import Verdict, evaluate_buckets

AWS_MANAGED_ALIAS = "alias/aws/s3"
NO_ENCRYPTION = "Default encryption is not enabled"
NOT_CMK = "Encryption present, not using CMK"


class BucketEncryption(Check):
    id = "S3-07"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()

        def evaluate(s3: S3Collector, bucket: dict[str, Any]) -> Verdict:
            rules = s3.encryption_rules(bucket)
            sse = ((rules or [{}])[0]).get("ApplyServerSideEncryptionByDefault") or {}
            algorithm = sse.get("SSEAlgorithm")
            key_id = sse.get("KMSMasterKeyID")
            details: dict[str, Any] = {
                "sse_algorithm": algorithm,
                "kms_key_id": key_id,
                "bucket_key_enabled": ((rules or [{}])[0]).get("BucketKeyEnabled"),
            }
            if not algorithm:
                details["rating_condition"] = NO_ENCRYPTION
                return False, "Default encryption is not enabled.", details
            if algorithm == "AES256":
                details["rating_condition"] = NOT_CMK
                return False, "Encrypted with SSE-S3 (S3 managed keys), not a CMK.", details
            if not key_id or str(key_id).endswith(AWS_MANAGED_ALIAS):
                details["rating_condition"] = NOT_CMK
                return False, f"Encrypted with {algorithm} using the AWS managed key.", details
            region = s3.bucket_region(bucket)
            try:
                key = ctx.collector(KmsCollector, region).describe_key(str(key_id))
            except AwsCallError as exc:
                # The key manager decides the outcome, so an unreadable key is an error.
                ctx.record_error(result, exc)
                details["key_manager"] = None
                return (
                    True,
                    f"Encrypted with {algorithm} key {key_id}; key manager unverified.",
                    details,
                )
            manager = key.get("KeyManager")
            details["key_manager"] = manager
            if manager == "CUSTOMER":
                return True, f"Encrypted with {algorithm} using a customer managed key.", details
            details["rating_condition"] = NOT_CMK
            return False, f"Encrypted with {algorithm} using an AWS managed key.", details

        return evaluate_buckets(ctx, result, evaluate)
