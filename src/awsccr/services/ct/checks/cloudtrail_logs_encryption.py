"""CT-07: CloudTrail logs encryption.

Without a KMS key, CloudTrail log files use SSE-S3: "Encryption present, not
using CMK". CloudTrail accepts only customer managed KMS keys, so a configured
key is compliant.
"""

from __future__ import annotations

from typing import Any, ClassVar

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult, Scope
from awsccr.services.ct.collector import CloudTrailCollector
from awsccr.services.ct.common import Verdict, evaluate_trails

NOT_CMK = "Encryption present, not using CMK"


def verdict(_: CloudTrailCollector, trail: dict[str, Any]) -> Verdict:
    key = trail.get("KmsKeyId")
    details: dict[str, Any] = {"kms_key_id": key}
    if key:
        return True, "Log files encrypted with a customer managed KMS key.", details
    details["rating_condition"] = NOT_CMK
    return False, "Log files use SSE-S3 only, not a customer managed KMS key.", details


class CloudtrailLogsEncryption(Check):
    id = "CT-07"
    scope: ClassVar[Scope | None] = Scope.GLOBAL  # per trail, once per account (D-044)

    def run(self, ctx: CheckContext) -> CheckResult:
        return evaluate_trails(ctx, ctx.result(), verdict)
