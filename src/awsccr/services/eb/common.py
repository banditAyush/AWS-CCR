"""Beanstalk environments and their load balancers (resolved through ElbCollector)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckError, CheckResult
from awsccr.services.eb.collector import EbCollector
from awsccr.services.elb.collector import ElbCollector, LoadBalancer
from awsccr.services.elb.common import load_balancers

# (compliant, reason, details) for one environment load balancer.
Verdict = tuple[bool, str, dict[str, Any]]


def evaluate_environment_lbs(
    ctx: CheckContext,
    result: CheckResult,
    evaluate: Callable[[ElbCollector, LoadBalancer], Verdict | None],
) -> CheckResult:
    """One resource per (environment, load balancer); ``None`` skips the load balancer."""
    eb = ctx.collector(EbCollector)
    envs = eb.environments()
    if not envs:
        result.note("No Elastic Beanstalk environments in this region.")
        return result
    elb = ctx.collector(ElbCollector)
    by_key: dict[str, LoadBalancer] | None = None
    without_lb: list[str] = []
    for env in envs:
        env_name = str(env.get("EnvironmentName"))
        env_id = str(env.get("EnvironmentId") or env_name)
        try:
            names = [
                str(lb.get("Name"))
                for lb in eb.environment_resources(env_id).get("LoadBalancers", [])
                if lb.get("Name")
            ]
            if names and by_key is None:
                by_key = {}
                for item in load_balancers(ctx):
                    by_key[item.name] = item
                    by_key[item.arn] = item
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        if not names:
            without_lb.append(env_name)
        for name in names:
            lb = (by_key or {}).get(name)
            if lb is None:
                result.errors.append(
                    CheckError(
                        error_type="NotFound",
                        message=f"Load balancer {name} of environment {env_name} was not found.",
                        account_id=ctx.account_id,
                        region=ctx.region,
                        service="elasticloadbalancing",
                        operation="DescribeLoadBalancers",
                    )
                )
                continue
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
                    "elasticbeanstalk-load-balancer",
                    name=f"{env_name} ({lb.name})",
                    id=f"{env_id}/{lb.name}",
                    arn=lb.arn,
                    compliant=compliant,
                    reason=reason,
                    details={
                        "environment": env_name,
                        "environment_id": env_id,
                        "application": env.get("ApplicationName"),
                        "load_balancer": lb.name,
                        "load_balancer_type": lb.kind,
                        **details,
                    },
                )
            )
    if without_lb:
        result.note(
            f"{len(without_lb)} environment(s) without a load balancer skipped "
            f"(single instance or worker): {', '.join(sorted(without_lb))}."
        )
    return result
