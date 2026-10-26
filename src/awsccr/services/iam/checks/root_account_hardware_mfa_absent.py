"""IAM-02: Root Account Hardware MFA Absent ("No MFA for Root Account")."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.iam.collector import IamCollector


def _is_root_device(device: dict[str, object]) -> bool:
    user = device.get("User")
    user_arn = str(user.get("Arn", "")) if isinstance(user, dict) else ""
    serial = str(device.get("SerialNumber", ""))
    return user_arn.endswith(":root") or serial.endswith(":mfa/root-account-mfa-device")


class RootAccountHardwareMfaAbsent(Check):
    id = "IAM-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        iam = ctx.collector(IamCollector)
        mfa_enabled = int(iam.account_summary().get("AccountMFAEnabled", 0)) == 1
        virtual = [d for d in iam.virtual_mfa_devices() if _is_root_device(d)]
        if not mfa_enabled:
            compliant, reason, kind = False, "Root account has no MFA.", "none"
        elif virtual:
            compliant, kind = False, "virtual"
            reason = "Root account uses a virtual MFA device; no hardware MFA."
        else:
            compliant, kind = True, "hardware_or_security_key"
            reason = "Root account MFA is enabled and is not a virtual device."
        result.add(
            ctx.resource(
                "root-account",
                name="root",
                id=f"{ctx.account_id}:root",
                arn=f"arn:{ctx.partition}:iam::{ctx.account_id}:root",
                compliant=compliant,
                reason=reason,
                details={
                    "account_mfa_enabled": mfa_enabled,
                    "mfa_type": kind,
                    "virtual_mfa_serials": [str(d.get("SerialNumber")) for d in virtual],
                    "report_as": "No MFA for Root Account",
                },
            )
        )
        return result
