"""REDSHIFT-06: Audit Logging Disabled (DescribeLoggingStatus)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.redshift.collector import RedshiftCollector
from awsccr.services.redshift.common import Verdict, each_cluster


def verdict(rs: RedshiftCollector, cluster: dict[str, Any]) -> Verdict:
    status = rs.logging_status(str(cluster["ClusterIdentifier"]))
    on = bool(status.get("LoggingEnabled"))
    dest = status.get("LogDestinationType") or ("s3" if status.get("BucketName") else None)
    details = {
        "audit_logging": on,
        "destination_type": dest,
        "log_exports": status.get("LogExports") or [],
    }
    if on:
        return True, f"Audit logging enabled ({dest}).", details
    return False, "Audit logging is disabled.", details


class AuditLoggingDisabled(Check):
    id = "REDSHIFT-06"

    def run(self, ctx: CheckContext) -> CheckResult:
        return each_cluster(ctx, ctx.result(), verdict)
