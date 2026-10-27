"""CT-09: CloudTrail bucket publicly accessible (owner S3-01: shared/s3.py).

Uses the S3-01 verdict for the trail's bucket. The remark also asks for S3
server access logging on the bucket, so a bucket without it is vulnerable too
(D-044).
"""

from __future__ import annotations

from typing import Any, ClassVar

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult, Scope
from awsccr.services.ct.collector import CloudTrailCollector
from awsccr.services.ct.common import Verdict, evaluate_trails
from awsccr.services.ct.trail_bucket import trail_bucket
from awsccr.services.s3.checks.s3_bucket_public_access import verdict as public_verdict
from awsccr.services.s3.collector import S3Collector
from awsccr.services.s3.common import account_block
from awsccr.shared.s3 import public_access


class CloudtrailBucketPubliclyAccessible(Check):
    id = "CT-09"
    scope: ClassVar[Scope | None] = Scope.GLOBAL  # per trail, once per account (D-044)

    def run(self, ctx: CheckContext) -> CheckResult:
        s3 = ctx.collector(S3Collector)
        result = ctx.result()
        block = (
            account_block(ctx, result) if ctx.collector(CloudTrailCollector).all_trails() else None
        )

        def evaluate(_: CloudTrailCollector, trail: dict[str, Any]) -> Verdict:
            bucket = trail_bucket(ctx, trail)
            ok, reason, details = public_verdict(public_access(s3, bucket, block))
            logging = s3.logging(bucket).get("LoggingEnabled")
            details["server_access_logging"] = bool(logging)
            problems = [] if ok else [reason.rstrip(".")]
            if not logging:
                problems.append("server access logging is disabled")
            if problems:
                return False, f"Bucket {bucket['Name']}: " + "; ".join(problems) + ".", details
            return True, f"Bucket {bucket['Name']} is not public and has access logging.", details

        return evaluate_trails(ctx, result, evaluate)
