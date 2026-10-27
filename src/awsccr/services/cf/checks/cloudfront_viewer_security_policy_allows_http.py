"""CF-05: CloudFront Viewer Security Policy allows HTTP (ViewerProtocolPolicy allow-all)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.cf.collector import CloudFrontCollector
from awsccr.services.cf.common import Verdict, behaviors, each_distribution


def verdict(_: CloudFrontCollector, dist: dict[str, Any]) -> Verdict:
    policies = {str(b.get("PathPattern")): b.get("ViewerProtocolPolicy") for b in behaviors(dist)}
    http = [path for path, policy in policies.items() if policy == "allow-all"]
    details = {"viewer_protocol_policies": policies}
    if http:
        return False, f"Behaviors allow plain HTTP: {', '.join(http)}.", details
    return True, "All behaviors redirect to or require HTTPS.", details


class CloudfrontViewerSecurityPolicyAllowsHttp(Check):
    id = "CF-05"

    def run(self, ctx: CheckContext) -> CheckResult:
        return each_distribution(ctx, ctx.result(), verdict)
