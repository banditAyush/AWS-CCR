"""SAGEMAKER-03: Sagemaker instance public internet access.

Notebook instances with DirectInternetAccess other than "Disabled" (the
default is Enabled) and Studio domains with AppNetworkAccessType other than
"VpcOnly" (the default is PublicInternetOnly) are vulnerable.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.backup.common import Ident, Verdict, evaluate_items
from awsccr.services.sagemaker.collector import SageMakerCollector
from awsccr.services.sagemaker.common import evaluate_notebooks, no_notebooks


def domain_ident(domain: dict[str, Any]) -> Ident:
    did = str(domain["DomainId"])
    name = str(domain.get("DomainName") or did)
    return f"{name} ({did})" if name != did else did, did, str(domain.get("DomainArn", ""))


class SagemakerInstancePublicInternetAcces(Check):
    id = "SAGEMAKER-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        sm = ctx.collector(SageMakerCollector)

        def notebook(nb: dict[str, Any]) -> Verdict:
            access = str(nb.get("DirectInternetAccess") or "Enabled")
            details = {"direct_internet_access": access, "subnet_id": nb.get("SubnetId")}
            if access == "Disabled":
                return True, "Direct internet access is disabled.", details
            return False, "Direct internet access is enabled.", details

        def domain(summary: dict[str, Any]) -> Verdict:
            detail = sm.domain(str(summary["DomainId"]))
            access = str(detail.get("AppNetworkAccessType") or "PublicInternetOnly")
            details = {
                "app_network_access_type": access,
                "vpc_id": detail.get("VpcId"),
                "status": detail.get("Status"),
            }
            if access == "VpcOnly":
                return True, "Studio domain network access is VPC only.", details
            return (
                False,
                "Studio domain allows public internet access (PublicInternetOnly).",
                details,
            )

        result = evaluate_notebooks(ctx, ctx.result(), notebook)
        evaluate_items(ctx, result, "sagemaker-domain", sm.domains(), domain_ident, domain)
        return no_notebooks(result, "SageMaker notebook instances or Studio domains")
