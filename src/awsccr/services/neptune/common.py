"""Neptune resources, read through the RDS API (engine "neptune")."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import CheckContext
from awsccr.services.rds.collector import RdsCollector

ENGINE = "neptune"


def clusters(ctx: CheckContext) -> list[dict[str, Any]]:
    return [c for c in ctx.collector(RdsCollector).clusters() if c.get("Engine") == ENGINE]


def instances(ctx: CheckContext) -> list[dict[str, Any]]:
    return [i for i in ctx.collector(RdsCollector).instances() if i.get("Engine") == ENGINE]
