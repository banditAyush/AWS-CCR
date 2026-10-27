"""SM-01: Secrets not encrypted using CMK.

No KmsKeyId (or alias/aws/secretsmanager) means the AWS managed key.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.sm.common import Verdict, each_secret
from awsccr.shared.kms_keys import CUSTOMER, key_manager


class SecretsNotEncryptedUsingCmk(Check):
    id = "SM-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(secret: dict[str, Any]) -> Verdict:
            key_id = secret.get("KmsKeyId") or None
            manager = "AWS" if not key_id else key_manager(ctx, str(key_id))
            details = {"kms_key_id": key_id, "key_manager": manager}
            if manager == CUSTOMER:
                return True, "Encrypted with a customer managed key.", details
            return False, "Encrypted with the AWS managed key (aws/secretsmanager).", details

        return each_secret(ctx, evaluate)
