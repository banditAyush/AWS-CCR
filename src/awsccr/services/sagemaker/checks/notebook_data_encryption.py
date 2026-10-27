"""SAGEMAKER-01: Notebook Data Encryption.

The notebook ML storage volume is always encrypted; without a KmsKeyId
SageMaker uses an AWS managed key ("Encryption present, not using CMK").
A KmsKeyId is classified with KMS DescribeKey.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.backup.common import Verdict
from awsccr.services.sagemaker.common import evaluate_notebooks, no_notebooks
from awsccr.shared.kms_keys import cmk_verdict


class NotebookDataEncryption(Check):
    id = "SAGEMAKER-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(nb: dict[str, Any]) -> Verdict:
            return cmk_verdict(
                ctx,
                True,
                nb.get("KmsKeyId"),
                default_key="ML storage volume is encrypted with an AWS managed key, not a CMK.",
            )

        return no_notebooks(evaluate_notebooks(ctx, ctx.result(), evaluate))
