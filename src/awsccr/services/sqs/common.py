"""Helpers shared by the SQS checks."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.sqs.collector import SqsCollector

# (compliant, reason, details) for one queue.
Verdict = tuple[bool, str, dict[str, Any]]


def queue_name(url: str) -> str:
    return url.rstrip("/").rsplit("/", 1)[-1]


def each_queue(
    ctx: CheckContext,
    evaluate: Callable[[dict[str, str]], Verdict],
) -> CheckResult:
    result = ctx.result()
    sqs = ctx.collector(SqsCollector)
    urls = sqs.queue_urls()
    if not urls:
        result.note("No SQS queues in this region.")
    for url in urls:
        name = queue_name(url)
        try:
            attrs = sqs.attributes(url)
            compliant, reason, details = evaluate(attrs)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        result.add(
            ctx.resource(
                "sqs-queue",
                name=name,
                id=url,
                arn=attrs.get("QueueArn", ctx.arn("sqs", name)),
                compliant=compliant,
                reason=reason,
                details={"fifo": name.endswith(".fifo"), **details},
            )
        )
    return result
