"""CF-04: CloudFront security policy using insecure SSL/TLS (viewer side).

Minimum protocol versions below TLSv1.2 are insecure. The default
*.cloudfront.net certificate always accepts TLSv1, so it is flagged too (D-048).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.cf.collector import CloudFrontCollector
from awsccr.services.cf.common import Verdict, each_distribution

INSECURE = {"SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"}


def verdict(_: CloudFrontCollector, dist: dict[str, Any]) -> Verdict:
    cert = dist.get("ViewerCertificate") or {}
    minimum = cert.get("MinimumProtocolVersion")
    default_cert = bool(cert.get("CloudFrontDefaultCertificate"))
    details = {"minimum_protocol_version": minimum, "default_certificate": default_cert}
    if default_cert:
        return False, "Uses the default CloudFront certificate (accepts TLSv1).", details
    if minimum in INSECURE:
        return False, f"Minimum viewer protocol {minimum} allows TLS below 1.2.", details
    return True, f"Minimum viewer protocol {minimum}.", details


class CloudfrontSecurityPolicyUsingInsecureSslTls(Check):
    id = "CF-04"

    def run(self, ctx: CheckContext) -> CheckResult:
        return each_distribution(ctx, ctx.result(), verdict)
