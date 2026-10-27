"""SES-03: SES Identity Unverified (verification status is not SUCCESS)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ses.common import Verdict, each_identity


class SesIdentityUnverified(Check):
    id = "SES-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(identity: dict[str, Any]) -> Verdict:
            state = str(identity.get("VerificationStatus") or "NOT_STARTED")
            details = {
                "verification_status": state,
                "verified_for_sending": identity.get("VerifiedForSendingStatus"),
            }
            if state == "SUCCESS":
                return True, "Identity is verified.", details
            return False, f"Identity is not verified (status {state}).", details

        return each_identity(ctx, evaluate)
