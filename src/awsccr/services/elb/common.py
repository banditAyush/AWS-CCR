"""Helpers shared by the ELB and ELBv2 checks."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.elb.collector import ElbCollector, LoadBalancer

# (compliant, reason, details) for one load balancer.
Verdict = tuple[bool, str, dict[str, Any]]


def load_balancers(ctx: CheckContext) -> list[LoadBalancer]:
    prefix = f"arn:{ctx.partition}:elasticloadbalancing:{ctx.api_region}:{ctx.account_id}:"
    return ctx.collector(ElbCollector).load_balancers(prefix)


def evaluate_lbs(
    ctx: CheckContext,
    result: CheckResult,
    items: list[LoadBalancer],
    evaluate: Callable[[ElbCollector, LoadBalancer], Verdict | None],
    kind_label: str = "load balancers",
) -> CheckResult:
    """Per load balancer; ``None`` skips it; a failure is an error, never compliant."""
    elb = ctx.collector(ElbCollector)
    if not items:
        result.note(f"No {kind_label} in this region.")
    for lb in items:
        try:
            verdict = evaluate(elb, lb)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        if verdict is None:
            continue
        compliant, reason, details = verdict
        result.add(
            ctx.resource(
                lb.resource_type,
                name=lb.name,
                id=lb.arn,
                arn=lb.arn,
                compliant=compliant,
                reason=reason,
                details={"type": lb.kind, "scheme": lb.scheme, **details},
            )
        )
    return result
