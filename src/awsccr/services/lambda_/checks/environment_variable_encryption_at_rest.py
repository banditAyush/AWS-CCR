"""LAMBDA-05: Environment variable encryption at-rest.

Lambda always encrypts variables at rest; without KMSKeyArn it uses the AWS
managed key ("Encryption present, not using CMK").
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.lambda_.collector import LambdaCollector
from awsccr.services.lambda_.common import Verdict, evaluate_functions

NOT_CMK = "Encryption present, not using CMK"


def verdict(_: LambdaCollector, fn: dict[str, Any]) -> Verdict:
    variables = (fn.get("Environment") or {}).get("Variables") or {}
    key = fn.get("KMSKeyArn")
    details: dict[str, Any] = {"variable_count": len(variables), "kms_key_arn": key}
    if not variables:
        return True, "No environment variables.", details
    if key:
        return True, "Variables encrypted with a customer managed KMS key.", details
    details["rating_condition"] = NOT_CMK
    return False, "Variables encrypted with the AWS managed key, not a CMK.", details


class EnvironmentVariableEncryptionAtRest(Check):
    id = "LAMBDA-05"

    def run(self, ctx: CheckContext) -> CheckResult:
        return evaluate_functions(ctx, ctx.result(), verdict)
