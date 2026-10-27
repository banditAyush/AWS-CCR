"""Helpers shared by the SageMaker checks."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.backup.common import Ident, Verdict, evaluate_items, no_resources
from awsccr.services.sagemaker.collector import SageMakerCollector


def notebook_ident(nb: dict[str, Any]) -> Ident:
    name = str(nb["NotebookInstanceName"])
    return name, name, str(nb.get("NotebookInstanceArn", ""))


def evaluate_notebooks(
    ctx: CheckContext,
    result: CheckResult,
    evaluate: Callable[[dict[str, Any]], Verdict],
) -> CheckResult:
    """Run ``evaluate`` on each notebook instance's DescribeNotebookInstance output."""
    sm = ctx.collector(SageMakerCollector)

    def described(nb: dict[str, Any]) -> Verdict:
        detail = sm.notebook(str(nb["NotebookInstanceName"]))
        compliant, reason, details = evaluate(detail)
        return compliant, reason, {"status": detail.get("NotebookInstanceStatus"), **details}

    evaluate_items(
        ctx,
        result,
        "sagemaker-notebook-instance",
        sm.notebook_instances(),
        notebook_ident,
        described,
    )
    return result


def no_notebooks(result: CheckResult, kind: str = "SageMaker notebook instances") -> CheckResult:
    return no_resources(result, kind)
