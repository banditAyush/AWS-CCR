"""Helpers shared by the RDS checks."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.rds.collector import RdsCollector

# (compliant, reason, details) for one resource.
Verdict = tuple[bool, str, dict[str, Any]]
EXCLUDED_ENGINES = ("neptune",)  # own catalog service (NEPTUNE-*)

DEFAULT_PORTS = {
    "mysql": 3306,
    "mariadb": 3306,
    "aurora": 3306,
    "aurora-mysql": 3306,
    "postgres": 5432,
    "aurora-postgresql": 5432,
    "oracle": 1521,
    "sqlserver": 1433,
    "docdb": 27017,
    "db2": 50000,
}


def engine_family(engine: str | None) -> str:
    """'oracle-ee' -> 'oracle', 'sqlserver-se' -> 'sqlserver', others unchanged."""
    engine = str(engine or "")
    for prefix in ("oracle", "sqlserver", "db2", "custom-oracle", "custom-sqlserver"):
        if engine.startswith(prefix):
            return prefix.removeprefix("custom-")
    return engine


def in_scope(resource: dict[str, Any]) -> bool:
    return not str(resource.get("Engine", "")).startswith(EXCLUDED_ENGINES)


def instances(ctx: CheckContext) -> list[dict[str, Any]]:
    return [i for i in ctx.collector(RdsCollector).instances() if in_scope(i)]


def clusters(ctx: CheckContext) -> list[dict[str, Any]]:
    return [c for c in ctx.collector(RdsCollector).clusters() if in_scope(c)]


def standalone_instances(ctx: CheckContext) -> list[dict[str, Any]]:
    """Instances not in a cluster (cluster members inherit cluster-level settings)."""
    return [i for i in instances(ctx) if not i.get("DBClusterIdentifier")]


def add_instance(
    ctx: CheckContext, result: CheckResult, inst: dict[str, Any], verdict: Verdict
) -> None:
    compliant, reason, details = verdict
    name = inst["DBInstanceIdentifier"]
    result.add(
        ctx.resource(
            "rds-instance",
            name=name,
            id=inst.get("DbiResourceId") or name,
            arn=inst.get("DBInstanceArn", ""),
            compliant=compliant,
            reason=reason,
            details={"engine": inst.get("Engine"), **details},
        )
    )


def add_cluster(
    ctx: CheckContext, result: CheckResult, cluster: dict[str, Any], verdict: Verdict
) -> None:
    compliant, reason, details = verdict
    name = cluster["DBClusterIdentifier"]
    result.add(
        ctx.resource(
            "rds-cluster",
            name=name,
            id=cluster.get("DbClusterResourceId") or name,
            arn=cluster.get("DBClusterArn", ""),
            compliant=compliant,
            reason=reason,
            details={"engine": cluster.get("Engine"), **details},
        )
    )


def evaluate_each(
    ctx: CheckContext,
    result: CheckResult,
    items: list[dict[str, Any]],
    evaluate: Callable[[dict[str, Any]], Verdict],
) -> CheckResult:
    """Evaluate instances and/or clusters; a failed item is an error, never compliant."""
    for item in items:
        try:
            verdict = evaluate(item)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        if "DBInstanceIdentifier" in item:
            add_instance(ctx, result, item, verdict)
        else:
            add_cluster(ctx, result, item, verdict)
    return result


def instances_and_clusters(ctx: CheckContext) -> list[dict[str, Any]]:
    """Standalone instances plus clusters: where cluster-level settings live."""
    return [*standalone_instances(ctx), *clusters(ctx)]


def name_of(item: dict[str, Any]) -> str:
    return str(item.get("DBInstanceIdentifier") or item.get("DBClusterIdentifier"))


def no_resources(result: CheckResult, kind: str = "RDS DB instances") -> None:
    if not result.resources and not result.errors:
        result.note(f"No {kind} in this region.")
