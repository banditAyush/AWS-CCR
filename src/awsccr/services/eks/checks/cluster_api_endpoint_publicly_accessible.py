"""EKS-01: Cluster API endpoint publicly accessible."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.eks.collector import EksCollector
from awsccr.services.eks.common import Verdict, evaluate_clusters

OPEN = "No access restrictions"
REGULATED = "Access is regulated using IAM and K8s RBAC"


def verdict(_: EksCollector, cluster: dict[str, Any]) -> Verdict:
    vpc = cluster.get("resourcesVpcConfig") or {}
    public = bool(vpc.get("endpointPublicAccess", True))  # AWS default when unset: public
    cidrs = list(vpc.get("publicAccessCidrs") or [])
    details: dict[str, Any] = {
        "endpoint_public_access": public,
        "endpoint_private_access": bool(vpc.get("endpointPrivateAccess")),
        "public_access_cidrs": cidrs,
    }
    if not public:
        return True, "API endpoint is private only.", details
    if not cidrs or "0.0.0.0/0" in cidrs:
        details["rating_condition"] = OPEN
        return False, "API endpoint is public and open to 0.0.0.0/0.", details
    details["rating_condition"] = REGULATED
    return False, f"API endpoint is public, limited to {', '.join(cidrs)}.", details


class ClusterApiEndpointPubliclyAccessible(Check):
    id = "EKS-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = evaluate_clusters(ctx, ctx.result(), verdict)
        result.note(
            "Whether IAM and Kubernetes RBAC regulate access is for the reviewer to confirm."
        )
        return result
