"""REDSHIFT-04: Parameter groups not enforcing SSL (require_ssl)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.redshift.collector import RedshiftCollector
from awsccr.services.redshift.common import Verdict, each_cluster, is_true, parameter_group


def verdict(rs: RedshiftCollector, cluster: dict[str, Any]) -> Verdict:
    group = parameter_group(cluster)
    value = rs.parameters(group).get("require_ssl") if group else None
    details = {"parameter_group": group, "require_ssl": value}
    if is_true(value):
        return True, f"require_ssl=true in {group}.", details
    return False, f"SSL not enforced: require_ssl={value} in {group}.", details


class ParameterGroupsNotEnforcingSsl(Check):
    id = "REDSHIFT-04"

    def run(self, ctx: CheckContext) -> CheckResult:
        return each_cluster(ctx, ctx.result(), verdict)
