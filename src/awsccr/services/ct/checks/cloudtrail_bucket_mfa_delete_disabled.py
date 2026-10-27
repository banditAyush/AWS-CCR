"""CT-06: CloudTrail bucket MFA Delete Disabled (owner S3-06: shared/s3.py)."""

from __future__ import annotations

from typing import Any, ClassVar

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult, Scope
from awsccr.services.ct.collector import CloudTrailCollector
from awsccr.services.ct.common import Verdict, evaluate_trails
from awsccr.services.ct.trail_bucket import trail_bucket
from awsccr.services.s3.collector import S3Collector
from awsccr.shared.s3 import mfa_delete


class CloudtrailBucketMfaDeleteDisabled(Check):
    id = "CT-06"
    scope: ClassVar[Scope | None] = Scope.GLOBAL  # per trail, once per account (D-044)

    def run(self, ctx: CheckContext) -> CheckResult:
        s3 = ctx.collector(S3Collector)
        result = ctx.result()

        def evaluate(_: CloudTrailCollector, trail: dict[str, Any]) -> Verdict:
            bucket = trail_bucket(ctx, trail)
            state = mfa_delete(s3, bucket)
            details = {"versioning": state.versioning, "mfa_delete": state.mfa_delete}
            return state.mfa_delete, f"Bucket {bucket['Name']}: {state.reason()}", details

        result.note("Combine with the S3-06 finding for the same bucket.")
        return evaluate_trails(ctx, result, evaluate)
