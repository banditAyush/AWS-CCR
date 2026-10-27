"""Helpers shared by the Secrets Manager checks."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.sm.collector import SecretsManagerCollector

# (compliant, reason, details) for one secret.
Verdict = tuple[bool, str, dict[str, Any]]


def each_secret(ctx: CheckContext, evaluate: Callable[[dict[str, Any]], Verdict]) -> CheckResult:
    result = ctx.result()
    secrets = ctx.collector(SecretsManagerCollector).secrets()
    if not secrets:
        result.note("No Secrets Manager secrets in this region.")
    for secret in secrets:
        try:
            compliant, reason, details = evaluate(secret)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        result.add(
            ctx.resource(
                "secretsmanager-secret",
                name=str(secret.get("Name") or secret["ARN"]),
                id=str(secret["ARN"]),
                arn=str(secret["ARN"]),
                compliant=compliant,
                reason=reason,
                details={"owning_service": secret.get("OwningService"), **details},
            )
        )
    return result
