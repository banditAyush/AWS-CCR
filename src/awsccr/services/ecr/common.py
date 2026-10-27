"""Helpers shared by the ECR checks."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ecr.collector import EcrCollector

# (compliant, reason, details) for one repository.
Verdict = tuple[bool, str, dict[str, Any]]


def each_repository(
    ctx: CheckContext,
    result: CheckResult,
    evaluate: Callable[[dict[str, Any]], Verdict],
) -> CheckResult:
    repos = ctx.collector(EcrCollector).repositories()
    if not repos:
        result.note("No ECR repositories in this region.")
    for repo in repos:
        try:
            compliant, reason, details = evaluate(repo)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        name = str(repo["repositoryName"])
        result.add(
            ctx.resource(
                "ecr-repository",
                name=name,
                id=name,
                arn=str(repo.get("repositoryArn", "")),
                compliant=compliant,
                reason=reason,
                details=details,
            )
        )
    return result
