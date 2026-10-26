"""IAM-11: IAM Access Analyzer Disabled (regional)."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.iam.collector import AccessAnalyzerCollector

EXTERNAL_ACCESS_TYPES = frozenset({"ACCOUNT", "ORGANIZATION"})


class IamAccessAnalyzerDisabled(Check):
    id = "IAM-11"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        analyzers = ctx.collector(AccessAnalyzerCollector).analyzers()
        active = [
            a
            for a in analyzers
            if a.get("status") == "ACTIVE" and a.get("type") in EXTERNAL_ACCESS_TYPES
        ]
        if active:
            reason = f"Active external-access analyzer: {', '.join(a['name'] for a in active)}."
        elif analyzers:
            reason = "No ACTIVE analyzer of type ACCOUNT or ORGANIZATION in this region."
        else:
            reason = "No IAM Access Analyzer in this region."
        result.add(
            ctx.resource(
                "access-analyzer-region",
                name=f"IAM Access Analyzer ({ctx.region})",
                id=f"{ctx.account_id}:{ctx.region}:access-analyzer",
                compliant=bool(active),
                reason=reason,
                details={
                    "analyzers": [
                        {
                            "name": a.get("name"),
                            "type": a.get("type"),
                            "status": a.get("status"),
                            "arn": a.get("arn"),
                        }
                        for a in analyzers
                    ]
                },
            )
        )
        return result
