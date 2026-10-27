"""Helpers shared by the Redshift checks."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.redshift.collector import RedshiftCollector

# (compliant, reason, details) for one cluster.
Verdict = tuple[bool, str, dict[str, Any]]


def parameter_group(cluster: dict[str, Any]) -> str | None:
    groups = cluster.get("ClusterParameterGroups") or []
    return str(groups[0]["ParameterGroupName"]) if groups else None


def is_true(value: Any) -> bool:
    return str(value).strip().lower() in ("true", "1", "on")


def each_cluster(
    ctx: CheckContext,
    result: CheckResult,
    evaluate: Callable[[RedshiftCollector, dict[str, Any]], Verdict],
) -> CheckResult:
    """Per cluster; a failed cluster is an error, never compliant."""
    rs = ctx.collector(RedshiftCollector)
    clusters = rs.clusters()
    if not clusters:
        result.note("No Redshift provisioned clusters in this region (Serverless not covered).")
    for cluster in clusters:
        cid = str(cluster["ClusterIdentifier"])
        try:
            compliant, reason, details = evaluate(rs, cluster)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        arn = str(
            cluster.get("ClusterNamespaceArn")
            or f"arn:{ctx.partition}:redshift:{ctx.api_region}:{ctx.account_id}:cluster:{cid}"
        )
        result.add(
            ctx.resource(
                "redshift-cluster",
                name=cid,
                id=cid,
                arn=arn,
                compliant=compliant,
                reason=reason,
                details=details,
            )
        )
    return result
