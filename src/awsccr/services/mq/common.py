"""Helpers shared by the Amazon MQ checks."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.mq.collector import MqCollector

Verdict = tuple[bool, str, dict[str, Any]]


def each_broker(
    ctx: CheckContext,
    result: CheckResult,
    evaluate: Callable[[MqCollector, dict[str, Any]], Verdict],
) -> CheckResult:
    mq = ctx.collector(MqCollector)
    brokers = mq.brokers()
    if not brokers:
        result.note("No Amazon MQ brokers in this region.")
    for broker in brokers:
        try:
            compliant, reason, details = evaluate(mq, broker)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        result.add(
            ctx.resource(
                "mq-broker",
                name=str(broker.get("BrokerName") or broker["BrokerId"]),
                id=str(broker["BrokerId"]),
                arn=str(broker.get("BrokerArn", "")),
                compliant=compliant,
                reason=reason,
                details={
                    "engine": broker.get("EngineType"),
                    "engine_version": broker.get("EngineVersion"),
                    **details,
                },
            )
        )
    return result
