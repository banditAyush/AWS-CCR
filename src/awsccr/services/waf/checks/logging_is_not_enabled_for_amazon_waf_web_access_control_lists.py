"""WAF-02: Logging is not enabled for Amazon WAF Web Access Control Lists.

Regional tasks read REGIONAL web ACLs; the global pass reads CLOUDFRONT web
ACLs (us-east-1).
"""

from __future__ import annotations

from typing import ClassVar

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.waf.collector import CLOUDFRONT_REGION, WafCollector


class LoggingIsNotEnabledForAmazonWafWebAccessControlLists(Check):
    id = "WAF-02"
    global_pass: ClassVar[bool] = True

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        scope = "CLOUDFRONT" if ctx.region is None else "REGIONAL"
        waf = ctx.collector(WafCollector)
        acls = waf.web_acls(scope)
        if not acls:
            result.note(f"No {scope} web ACLs.")
        for acl in acls:
            try:
                config = waf.logging_configuration(scope, acl["ARN"])
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            destinations = list((config or {}).get("LogDestinationConfigs", []))
            result.add(
                ctx.resource(
                    "waf-web-acl",
                    name=acl["Name"],
                    id=acl["ARN"],
                    arn=acl["ARN"],
                    region=CLOUDFRONT_REGION if scope == "CLOUDFRONT" else None,
                    compliant=bool(config),
                    reason=(
                        f"Logging to {', '.join(destinations)}."
                        if config
                        else "Web ACL logging is not enabled."
                    ),
                    details={"scope": scope, "log_destinations": destinations},
                )
            )
        return result
