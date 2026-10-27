"""Helpers shared by the EMR checks."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.emr.collector import EmrCollector

Verdict = tuple[bool, str, dict[str, Any]]


def each_cluster(
    ctx: CheckContext,
    result: CheckResult,
    evaluate: Callable[[EmrCollector, dict[str, Any]], Verdict],
) -> CheckResult:
    emr = ctx.collector(EmrCollector)
    clusters = emr.clusters()
    if not clusters:
        result.note("No active EMR clusters in this region.")
    for cluster in clusters:
        try:
            compliant, reason, details = evaluate(emr, cluster)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        result.add(
            ctx.resource(
                "emr-cluster",
                name=f"{cluster.get('Name')} ({cluster['Id']})",
                id=str(cluster["Id"]),
                arn=str(cluster.get("ClusterArn", "")),
                compliant=compliant,
                reason=reason,
                details={"state": (cluster.get("Status") or {}).get("State"), **details},
            )
        )
    return result
