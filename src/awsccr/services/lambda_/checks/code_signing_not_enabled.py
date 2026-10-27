"""LAMBDA-03: Code Signing not enabled (zip functions; images cannot use code signing)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.lambda_.collector import LambdaCollector
from awsccr.services.lambda_.common import Verdict, evaluate_functions


def verdict(lam: LambdaCollector, fn: dict[str, Any]) -> Verdict | None:
    if fn.get("PackageType") == "Image":
        return None
    csc = lam.code_signing_config(fn["FunctionName"])
    details = {"code_signing_config": csc}
    if csc:
        return True, "Code signing configuration attached.", details
    return False, "No code signing configuration.", details


class CodeSigningNotEnabled(Check):
    id = "LAMBDA-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = evaluate_functions(ctx, ctx.result(), verdict)
        result.note("Container image functions are skipped (code signing applies to zip packages).")
        return result
