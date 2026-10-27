"""EKS-04: K8S cluster logging disabled (all five control-plane log types)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.eks.collector import EksCollector
from awsccr.services.eks.common import Verdict, evaluate_clusters

LOG_TYPES = ("api", "audit", "authenticator", "controllerManager", "scheduler")


def verdict(_: EksCollector, cluster: dict[str, Any]) -> Verdict:
    enabled: set[str] = set()
    for entry in (cluster.get("logging") or {}).get("clusterLogging", []):
        if entry.get("enabled"):
            enabled.update(entry.get("types", []))
    missing = [t for t in LOG_TYPES if t not in enabled]
    details = {"enabled_log_types": sorted(enabled), "missing_log_types": missing}
    if not missing:
        return True, "All control-plane log types are enabled.", details
    return False, f"Control-plane logging disabled for: {', '.join(missing)}.", details


class K8sClusterLoggingDisabled(Check):
    id = "EKS-04"

    def run(self, ctx: CheckContext) -> CheckResult:
        return evaluate_clusters(ctx, ctx.result(), verdict)
