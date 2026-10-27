"""REDSHIFT-02: Cluster Publicly Accessible (owner; shared/public_cluster.py reused by EMR-01)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.redshift.collector import RedshiftCollector
from awsccr.services.redshift.common import Verdict, each_cluster
from awsccr.shared.public_cluster import public_cluster


class ClusterPubliclyAccessible(Check):
    id = "REDSHIFT-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(_: RedshiftCollector, cluster: dict[str, Any]) -> Verdict:
            endpoint = (cluster.get("Endpoint") or {}).get("Address")
            public = (endpoint or "public") if cluster.get("PubliclyAccessible") else None
            ids = [g["VpcSecurityGroupId"] for g in cluster.get("VpcSecurityGroups", [])]
            return public_cluster(ctx, public_endpoint=public, group_ids=ids)

        return each_cluster(ctx, ctx.result(), evaluate)
