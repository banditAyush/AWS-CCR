"""Helpers shared by the EKS checks."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.eks.collector import EksCollector

# (compliant, reason, details) for one cluster.
Verdict = tuple[bool, str, dict[str, Any]]


def evaluate_clusters(
    ctx: CheckContext,
    result: CheckResult,
    evaluate: Callable[[EksCollector, dict[str, Any]], Verdict],
) -> CheckResult:
    """Per cluster; a failed cluster is an error, never compliant."""
    eks = ctx.collector(EksCollector)
    names = eks.cluster_names()
    if not names:
        result.note("No EKS clusters in this region.")
    for name in names:
        try:
            cluster = eks.cluster(name)
            compliant, reason, details = evaluate(eks, cluster)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        result.add(
            ctx.resource(
                "eks-cluster",
                name=name,
                id=name,
                arn=str(cluster.get("arn", "")),
                compliant=compliant,
                reason=reason,
                details={"version": cluster.get("version"), **details},
            )
        )
    return result
