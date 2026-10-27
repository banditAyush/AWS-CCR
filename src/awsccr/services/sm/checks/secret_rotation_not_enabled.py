"""SM-02: Secret Rotation not enabled (RotationEnabled is false).

The rating applies to secrets that are not API/access keys for external
services; that distinction is the reviewer's (noted on findings).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.sm.common import Verdict, each_secret


class SecretRotationNotEnabled(Check):
    id = "SM-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(secret: dict[str, Any]) -> Verdict:
            enabled = bool(secret.get("RotationEnabled"))
            details = {
                "rotation_enabled": enabled,
                "rotation_rules": secret.get("RotationRules"),
                "last_rotated": str(secret["LastRotatedDate"])
                if secret.get("LastRotatedDate")
                else None,
            }
            if enabled:
                return True, "Automatic rotation is enabled.", details
            return False, "Automatic rotation is not enabled.", details

        result = each_secret(ctx, evaluate)
        if result.vulnerable_resources:
            result.note(
                "Reviewer: secrets that are API/access keys for external services "
                "may be excluded from this finding (rating condition)."
            )
        return result
