"""Load balancer access logging (owner: ELB-01; reused by EB-01)."""

from __future__ import annotations

from typing import Any

from awsccr.services.elb.collector import ElbCollector, LoadBalancer


def access_logging(elb: ElbCollector, lb: LoadBalancer) -> tuple[bool, dict[str, Any]]:
    """(enabled, details). Raises AwsCallError if attributes cannot be read."""
    if lb.kind == "classic":
        log = elb.classic_attributes(lb.name).get("AccessLog") or {}
        return bool(log.get("Enabled")), {"s3_bucket": log.get("S3BucketName")}
    attrs = elb.v2_attributes(lb.arn)
    enabled = attrs.get("access_logs.s3.enabled", "false").lower() == "true"
    return enabled, {"s3_bucket": attrs.get("access_logs.s3.bucket") or None}
