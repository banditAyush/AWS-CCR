"""LAMBDA-02: Function with Admin privileges (partial; owner IAM-05: shared/iam_role_check.py)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.lambda_.collector import LambdaCollector
from awsccr.services.lambda_.common import Verdict, evaluate_functions
from awsccr.shared.iam_role_check import evaluate_role


class FunctionWithAdminPrivileges(Check):
    id = "LAMBDA-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(_: LambdaCollector, fn: dict[str, Any]) -> Verdict:
            return evaluate_role(ctx, str(fn.get("Role")))

        result = evaluate_functions(ctx, ctx.result(), evaluate)
        result.note(
            "Verify the execution roles manually (remark); policies are attached as evidence."
        )
        return result
