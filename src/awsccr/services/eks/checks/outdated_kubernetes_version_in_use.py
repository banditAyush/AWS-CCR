"""EKS-03: Outdated Kubernetes version in use.

Uses EKS DescribeClusterVersions: anything other than standard support
(extended support or unsupported) is outdated (D-045).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.eks.collector import EksCollector
from awsccr.services.eks.common import Verdict, evaluate_clusters


def verdict(eks: EksCollector, cluster: dict[str, Any]) -> Verdict:
    version = str(cluster.get("version"))
    info = eks.version_status(version)
    status = info.get("versionStatus") or info.get("status")
    details = {
        "version_status": status,
        "end_of_standard_support": str(info.get("endOfStandardSupportDate") or "") or None,
        "end_of_extended_support": str(info.get("endOfExtendedSupportDate") or "") or None,
    }
    if str(status).upper() == "STANDARD_SUPPORT":
        return True, f"Kubernetes {version} is in standard support.", details
    if status is None:
        return False, f"Kubernetes {version} support status unknown.", details
    return False, f"Kubernetes {version} is {str(status).lower().replace('_', ' ')}.", details


class OutdatedKubernetesVersionInUse(Check):
    id = "EKS-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        return evaluate_clusters(ctx, ctx.result(), verdict)
