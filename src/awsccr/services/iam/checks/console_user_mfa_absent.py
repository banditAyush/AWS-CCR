"""IAM-04: Console User MFA Absent."""

from __future__ import annotations

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.iam.collector import IamCollector
from awsccr.services.iam.common import is_true


class ConsoleUserMfaAbsent(Check):
    id = "IAM-04"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        iam = ctx.collector(IamCollector)
        console_users = [r for r in iam.user_report_rows() if is_true(r.get("password_enabled"))]
        if not console_users:
            result.note("No IAM users with console passwords.")
        for row in console_users:
            name = row["user"]
            report_mfa = is_true(row.get("mfa_active"))
            devices: list[str] | None = None
            if not report_mfa:
                # The report can be up to 4 hours old; confirm with the live API.
                try:
                    devices = [str(d.get("SerialNumber")) for d in iam.mfa_devices(name)]
                except AwsCallError as exc:
                    ctx.record_error(result, exc)
            has_mfa = report_mfa or bool(devices)
            result.add(
                ctx.resource(
                    "iam-user",
                    name=name,
                    id=name,
                    arn=row.get("arn", ""),
                    compliant=has_mfa,
                    reason="MFA enabled." if has_mfa else "Console password enabled without MFA.",
                    details={
                        "mfa_active_in_report": report_mfa,
                        "mfa_devices_live": devices,
                        "password_last_used": row.get("password_last_used"),
                    },
                )
            )
        return result
