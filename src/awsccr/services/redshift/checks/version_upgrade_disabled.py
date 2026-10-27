"""REDSHIFT-07: Version Upgrade Disabled (AllowVersionUpgrade)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.redshift.collector import RedshiftCollector
from awsccr.services.redshift.common import Verdict, each_cluster


def verdict(_: RedshiftCollector, cluster: dict[str, Any]) -> Verdict:
    on = bool(cluster.get("AllowVersionUpgrade"))
    details = {"allow_version_upgrade": on, "cluster_version": cluster.get("ClusterVersion")}
    return on, f"Automatic major version upgrade is {'allowed' if on else 'disabled'}.", details


class VersionUpgradeDisabled(Check):
    id = "REDSHIFT-07"

    def run(self, ctx: CheckContext) -> CheckResult:
        return each_cluster(ctx, ctx.result(), verdict)
