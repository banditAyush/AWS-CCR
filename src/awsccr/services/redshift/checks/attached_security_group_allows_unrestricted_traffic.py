"""REDSHIFT-03: Attached Security Group allows unrestricted traffic (owner EC2-08)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.redshift.collector import RedshiftCollector
from awsccr.services.redshift.common import Verdict, each_cluster
from awsccr.shared.sg_resource_check import group_exposure


class AttachedSecurityGroupAllowsUnrestrictedTraffic(Check):
    id = "REDSHIFT-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(_: RedshiftCollector, cluster: dict[str, Any]) -> Verdict:
            ids = [g["VpcSecurityGroupId"] for g in cluster.get("VpcSecurityGroups", [])]
            return group_exposure(ctx, ids)

        return each_cluster(ctx, ctx.result(), evaluate)
