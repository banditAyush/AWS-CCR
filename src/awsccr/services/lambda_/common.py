"""Helpers shared by the Lambda checks."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.lambda_.collector import LambdaCollector

# (compliant, reason, details) for one function.
Verdict = tuple[bool, str, dict[str, Any]]


def evaluate_functions(
    ctx: CheckContext,
    result: CheckResult,
    evaluate: Callable[[LambdaCollector, dict[str, Any]], Verdict | None],
) -> CheckResult:
    """Per function; ``None`` skips it; a failed function is an error, never compliant."""
    lam = ctx.collector(LambdaCollector)
    functions = lam.functions()
    if not functions:
        result.note("No Lambda functions in this region.")
    for fn in functions:
        try:
            verdict = evaluate(lam, fn)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        if verdict is None:
            continue
        compliant, reason, details = verdict
        result.add(
            ctx.resource(
                "lambda-function",
                name=fn["FunctionName"],
                id=fn["FunctionName"],
                arn=fn.get("FunctionArn", ""),
                compliant=compliant,
                reason=reason,
                details={"runtime": fn.get("Runtime"), **details},
            )
        )
    return result


def policy_document(lam: LambdaCollector, name: str) -> dict[str, Any] | None:
    text = lam.policy(name)
    if not text:
        return None
    try:
        doc = json.loads(text)
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None
