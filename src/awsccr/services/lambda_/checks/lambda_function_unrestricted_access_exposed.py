"""LAMBDA-06: Lambda function unrestricted access/exposed (partial).

Vulnerable when the resource policy allows Principal "*" with no condition.
Statements with conditions are listed for the manual review the remark asks for.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.lambda_.collector import LambdaCollector
from awsccr.services.lambda_.common import Verdict, evaluate_functions, policy_document
from awsccr.shared.iam_policy import statements
from awsccr.shared.s3 import is_public_principal


def verdict(lam: LambdaCollector, fn: dict[str, Any]) -> Verdict:
    doc = policy_document(lam, fn["FunctionName"])
    public = [
        s
        for s in statements(doc)
        if s.get("Effect") == "Allow" and is_public_principal(s.get("Principal"))
    ]
    open_ = [str(s.get("Sid") or "(no Sid)") for s in public if not s.get("Condition")]
    conditional = [str(s.get("Sid") or "(no Sid)") for s in public if s.get("Condition")]
    details = {
        "has_resource_policy": doc is not None,
        "public_unconditional_statements": open_,
        "public_conditional_statements": conditional,
    }
    if open_:
        return False, f"Resource policy allows anyone to invoke ({', '.join(open_)}).", details
    if conditional:
        return True, "Public statements are limited by conditions; review them.", details
    return True, "No public statements in the resource policy.", details


class LambdaFunctionUnrestrictedAccessExposed(Check):
    id = "LAMBDA-06"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = evaluate_functions(ctx, ctx.result(), verdict)
        result.note("Review the principal section of each resource policy (remark).")
        return result
