"""ECS-05: Enable CloudWatch Container Insights.

Fails a cluster whose ``containerInsights`` setting is not ``enabled`` or
``enhanced`` (a missing setting means disabled). INACTIVE (deleted) clusters
are skipped.
"""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ecs.collector import EcsCollector

ON = {"enabled", "enhanced"}


class EnableCloudwatchContainerInsights(Check):
    id = "ECS-05"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        found = ctx.collector(EcsCollector).clusters()
        clusters = [c for c in found if c.get("status") != "INACTIVE"]
        if len(found) > len(clusters):
            result.note(f"{len(found) - len(clusters)} INACTIVE (deleted) cluster(s) skipped.")
        if not clusters:
            result.note("No ECS clusters in this region.")
        for cluster in clusters:
            settings = {s.get("name"): s.get("value") for s in cluster.get("settings") or []}
            value = settings.get("containerInsights")
            on = str(value).lower() in ON
            arn = str(cluster.get("clusterArn", ""))
            result.add(
                ctx.resource(
                    "ecs-cluster",
                    name=str(cluster.get("clusterName") or arn),
                    id=arn,
                    arn=arn,
                    compliant=on,
                    reason=f"Container Insights is {value}."
                    if value
                    else "Container Insights is not configured (disabled).",
                    details={"container_insights": value, "status": cluster.get("status")},
                )
            )
        return result
