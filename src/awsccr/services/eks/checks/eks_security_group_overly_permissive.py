"""EKS-02: EKS Security group overly permissive (owner EC2-08: shared/sg_resource_check.py)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.eks.collector import EksCollector
from awsccr.services.eks.common import Verdict, evaluate_clusters
from awsccr.shared.sg_resource_check import group_exposure


class EksSecurityGroupOverlyPermissive(Check):
    id = "EKS-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(_: EksCollector, cluster: dict[str, Any]) -> Verdict:
            vpc = cluster.get("resourcesVpcConfig") or {}
            ids = list(vpc.get("securityGroupIds") or [])
            if vpc.get("clusterSecurityGroupId"):
                ids.append(str(vpc["clusterSecurityGroupId"]))
            return group_exposure(ctx, list(dict.fromkeys(ids)))

        return evaluate_clusters(ctx, ctx.result(), evaluate)
