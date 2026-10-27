"""SAGEMAKER-02: Root Access Enabled for Sagemaker instances (contextual).

Notebook instances with RootAccess other than "Disabled" (the default is
Enabled) are vulnerable.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.backup.common import Verdict
from awsccr.services.sagemaker.common import evaluate_notebooks, no_notebooks


class RootAccessEnabledForSagemakerInstances(Check):
    id = "SAGEMAKER-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(nb: dict[str, Any]) -> Verdict:
            root = str(nb.get("RootAccess") or "Enabled")
            details = {"root_access": root}
            if root == "Disabled":
                return True, "Root access is disabled.", details
            return False, "Root access is enabled for notebook users.", details

        return no_notebooks(evaluate_notebooks(ctx, ctx.result(), evaluate))
