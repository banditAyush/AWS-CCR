"""LAMBDA-08: Lambda function using Outdated Runtime.

Vulnerable when the runtime is deprecated or deprecates within
``thresholds.runtime_deprecation_days`` (default 180, "next few months").
"""

from __future__ import annotations

from datetime import date
from typing import Any

from awsccr.core import clock
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.lambda_.collector import LambdaCollector
from awsccr.services.lambda_.common import Verdict, evaluate_functions
from awsccr.services.lambda_.runtimes import DEPRECATION_DATES

DEFAULT_WINDOW_DAYS = 180


class LambdaFunctionUsingOutdatedRuntime(Check):
    id = "LAMBDA-08"

    def run(self, ctx: CheckContext) -> CheckResult:
        window = int(ctx.threshold("runtime_deprecation_days", DEFAULT_WINDOW_DAYS))
        today = clock.now().date()

        def evaluate(_: LambdaCollector, fn: dict[str, Any]) -> Verdict | None:
            runtime = fn.get("Runtime")
            if not runtime:
                return None  # container image: no managed runtime
            deprecated: date | None = DEPRECATION_DATES.get(str(runtime))
            details: dict[str, Any] = {
                "deprecation_date": deprecated.isoformat() if deprecated else None,
                "window_days": window,
            }
            if deprecated is None:
                return True, f"{runtime} has no announced deprecation in the table.", details
            days = (deprecated - today).days
            if days < 0:
                return False, f"{runtime} was deprecated on {deprecated.isoformat()}.", details
            if days <= window:
                return (
                    False,
                    f"{runtime} is deprecated on {deprecated.isoformat()} ({days} days).",
                    details,
                )
            return True, f"{runtime} is supported until {deprecated.isoformat()}.", details

        result = evaluate_functions(ctx, ctx.result(), evaluate)
        result.note(
            "Runtime dates come from services/lambda_/runtimes.py; verify against AWS docs."
        )
        return result
