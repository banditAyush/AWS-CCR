"""SES-01: DKIM Disabled.

Compliant only when DKIM signing is enabled and its status is SUCCESS. Signing
enabled with DNS records pending or failed does not sign mail, so it is flagged.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ses.common import Verdict, each_identity


class DkimDisabled(Check):
    id = "SES-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(identity: dict[str, Any]) -> Verdict:
            dkim = identity.get("DkimAttributes") or {}
            enabled = bool(dkim.get("SigningEnabled"))
            state = str(dkim.get("Status") or "NOT_STARTED")
            details = {
                "dkim_signing_enabled": enabled,
                "dkim_status": state,
                "signing_origin": dkim.get("SigningAttributesOrigin"),
            }
            if not enabled:
                return False, "DKIM signing is disabled.", details
            if state != "SUCCESS":
                return False, f"DKIM signing is enabled but its status is {state}.", details
            return True, "DKIM signing is enabled and verified.", details

        return each_identity(ctx, evaluate)
