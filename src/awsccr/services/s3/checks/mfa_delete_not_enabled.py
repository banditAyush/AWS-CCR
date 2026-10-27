"""S3-06: MFA Delete Not Enabled (owner; reused by CT-06)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.s3.collector import S3Collector
from awsccr.services.s3.common import Verdict, evaluate_buckets
from awsccr.shared.s3 import mfa_delete


class MfaDeleteNotEnabled(Check):
    id = "S3-06"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()

        def evaluate(s3: S3Collector, bucket: dict[str, Any]) -> Verdict:
            state = mfa_delete(s3, bucket)
            details = {"versioning": state.versioning, "mfa_delete": state.mfa_delete}
            return state.mfa_delete, state.reason(), details

        return evaluate_buckets(ctx, result, evaluate)
