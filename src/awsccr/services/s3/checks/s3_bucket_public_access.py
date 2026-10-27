"""S3-01: S3 Bucket Public Access (owner; reused by CT-09)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.s3.collector import S3Collector
from awsccr.services.s3.common import Verdict, account_block, evaluate_buckets
from awsccr.shared.s3 import PublicAccess, public_access

PUBLIC = '"Block Public Access" off, Public access allowed'
NOT_PUBLIC = '"Block Public Access" off, but bucket ACLs prevent public access'


def verdict(access: PublicAccess) -> Verdict:
    """Vulnerable when public, or when Block Public Access is not fully on (D-040)."""
    details = access.details()
    if access.is_public:
        details["rating_condition"] = PUBLIC
        return False, "Bucket is public: " + "; ".join(access.public_via()) + ".", details
    if not access.block_fully_on:
        details["rating_condition"] = NOT_PUBLIC
        missing = ", ".join(access.missing_block_flags)
        return False, f"Block Public Access not fully on ({missing} off); not public now.", details
    return True, "Block Public Access fully on; bucket is not public.", details


class S3BucketPublicAccess(Check):
    id = "S3-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        block = account_block(ctx, result)
        result.evidence["account_block_public_access"] = block

        def evaluate(s3: S3Collector, bucket: dict[str, Any]) -> Verdict:
            return verdict(public_access(s3, bucket, block))

        return evaluate_buckets(ctx, result, evaluate)
