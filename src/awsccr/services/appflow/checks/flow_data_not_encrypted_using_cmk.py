"""APPFLOW-01: Flow data not encrypted using CMK.

AppFlow always encrypts flow data; without a kmsArn it uses the AWS managed
key (alias/aws/appflow). A kmsArn is classified with KMS DescribeKey.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.appflow.collector import AppFlowCollector
from awsccr.services.backup.common import Ident, Verdict, evaluate_items, no_resources
from awsccr.shared.kms_keys import key_manager


def ident(flow: dict[str, Any]) -> Ident:
    name = str(flow["flowName"])
    return name, name, str(flow.get("flowArn", ""))


class FlowDataNotEncryptedUsingCmk(Check):
    id = "APPFLOW-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        af = ctx.collector(AppFlowCollector)

        def evaluate(summary: dict[str, Any]) -> Verdict:
            flow = af.flow(str(summary["flowName"]))
            key = flow.get("kmsArn")
            details: dict[str, Any] = {
                "kms_arn": key,
                "flow_status": flow.get("flowStatus"),
                "source": summary.get("sourceConnectorType"),
                "destination": summary.get("destinationConnectorType"),
            }
            if not key:
                return False, "Flow data is encrypted with the AWS managed key, not a CMK.", details
            manager = key_manager(ctx, str(key))
            details["key_manager"] = manager
            if manager == "CUSTOMER":
                return True, "Flow data is encrypted with a customer managed KMS key.", details
            return False, "Flow data is encrypted with an AWS managed KMS key, not a CMK.", details

        result = ctx.result()
        evaluate_items(ctx, result, "appflow-flow", af.flows(), ident, evaluate)
        return no_resources(result, "AppFlow flows")
