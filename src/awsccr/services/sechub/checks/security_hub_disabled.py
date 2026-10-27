"""SECHUB-01: Security Hub Disabled.

One resource per region: the hub. DescribeHub's InvalidAccessException (account
not subscribed) means disabled. Enabled standards are attached as evidence.
"""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.sechub.collector import SecurityHubCollector


class SecurityHubDisabled(Check):
    id = "SECHUB-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        sechub = ctx.collector(SecurityHubCollector)
        hub = sechub.hub()
        arn = str((hub or {}).get("HubArn") or ctx.arn("securityhub", "hub/default"))
        resource = ctx.resource(
            "securityhub-hub",
            name=f"Security Hub ({ctx.api_region})",
            id=arn,
            arn=arn,
            compliant=hub is not None,
            reason="Security Hub is enabled."
            if hub
            else "Security Hub is not enabled in this region.",
            details={
                "enabled": hub is not None,
                "subscribed_at": (hub or {}).get("SubscribedAt"),
                "auto_enable_controls": (hub or {}).get("AutoEnableControls"),
            },
        )
        result.add(resource)
        if hub is None:
            result.note(
                "Reviewer: verify no external service is used for the same purpose "
                "(rating condition)."
            )
        else:
            ctx.add_evidence(
                result,
                "enabled_standards",
                lambda: [
                    {"arn": s.get("StandardsArn"), "status": s.get("StandardsStatus")}
                    for s in sechub.enabled_standards()
                ],
            )
        return result
