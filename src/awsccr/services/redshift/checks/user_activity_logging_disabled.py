"""REDSHIFT-05: User Activity Logging Disabled (enable_user_activity_logging).

The user activity log is only written when audit logging is on, so both are required.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.redshift.collector import RedshiftCollector
from awsccr.services.redshift.common import Verdict, each_cluster, is_true, parameter_group


def verdict(rs: RedshiftCollector, cluster: dict[str, Any]) -> Verdict:
    group = parameter_group(cluster)
    param = is_true(rs.parameters(group).get("enable_user_activity_logging")) if group else False
    audit = bool(rs.logging_status(str(cluster["ClusterIdentifier"])).get("LoggingEnabled"))
    details = {
        "parameter_group": group,
        "enable_user_activity_logging": param,
        "audit_logging": audit,
    }
    if param and audit:
        return True, "User activity logging is enabled.", details
    missing = [
        n for n, ok in (("enable_user_activity_logging", param), ("audit logging", audit)) if not ok
    ]
    return False, f"User activity logging is off ({', '.join(missing)} disabled).", details


class UserActivityLoggingDisabled(Check):
    id = "REDSHIFT-05"

    def run(self, ctx: CheckContext) -> CheckResult:
        return each_cluster(ctx, ctx.result(), verdict)
