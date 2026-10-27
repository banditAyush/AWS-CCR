"""EFS-01: File system Encryption.

Unencrypted file systems are "No encryption present"; encryption with the
AWS managed key (alias/aws/elasticfilesystem) is "Encryption present, not
using CMK". The key manager is read with KMS DescribeKey.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.backup.common import Verdict, evaluate_items, no_resources
from awsccr.services.efs.collector import EfsCollector
from awsccr.services.efs.common import fs_ident
from awsccr.shared.kms_keys import cmk_verdict


class FileSystemEncryption(Check):
    id = "EFS-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(fs: dict[str, Any]) -> Verdict:
            return cmk_verdict(
                ctx,
                bool(fs.get("Encrypted")),
                fs.get("KmsKeyId"),
                unencrypted="File system is not encrypted at rest.",
            )

        result = ctx.result()
        fs_list = ctx.collector(EfsCollector).file_systems()
        evaluate_items(ctx, result, "efs-file-system", fs_list, fs_ident, evaluate)
        return no_resources(result, "EFS file systems")
