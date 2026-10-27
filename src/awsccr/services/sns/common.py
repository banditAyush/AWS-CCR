"""Helpers shared by the SNS checks."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.sns.collector import SnsCollector, topic_name

# (compliant, reason, details) for one topic.
Verdict = tuple[bool, str, dict[str, Any]]


def policy_document(attrs: dict[str, str]) -> Any:
    """The topic policy as a dict, ``{}`` when absent, None when unparseable."""
    text = attrs.get("Policy")
    if not text:
        return {}
    try:
        return json.loads(text)
    except ValueError:
        return None


def each_topic(
    ctx: CheckContext,
    result: CheckResult,
    evaluate: Callable[[SnsCollector, str, dict[str, str]], Verdict],
) -> CheckResult:
    """Evaluate every topic; a topic whose attributes cannot be read is an error."""
    sns = ctx.collector(SnsCollector)
    topics = sns.topics()
    if not topics:
        result.note("No SNS topics in this region.")
    for arn in topics:
        try:
            attrs = sns.attributes(arn)
            compliant, reason, details = evaluate(sns, arn, attrs)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        result.add(
            ctx.resource(
                "sns-topic",
                name=topic_name(arn),
                id=arn,
                arn=arn,
                compliant=compliant,
                reason=reason,
                details=details,
            )
        )
    return result
