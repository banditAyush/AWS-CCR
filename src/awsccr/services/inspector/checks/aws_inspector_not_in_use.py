"""INSPECTOR-01: AWS Inspector not in use.

One resource per account and region. Vulnerable when Inspector (v2) is not
ENABLED, or when it is enabled but EC2, ECR or Lambda standard scanning is
not ENABLED. The tracker condition asks the reviewer to verify that no
external scanning service is used instead.
"""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.inspector.collector import InspectorCollector
from awsccr.services.inspector.common import CORE_SCANS, account_name, scan_states, state


class AwsInspectorNotInUse(Check):
    id = "INSPECTOR-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        status = ctx.collector(InspectorCollector).account_status()
        overall = state(status)
        scans = scan_states(status)
        disabled = [label for key, label in CORE_SCANS.items() if scans[key] != "ENABLED"]
        if overall != "ENABLED":
            compliant, reason = False, f"Amazon Inspector is not enabled (status {overall})."
        elif disabled:
            compliant = False
            reason = f"Amazon Inspector is enabled but not scanning: {', '.join(disabled)}."
        else:
            compliant, reason = True, "Amazon Inspector is enabled for EC2, ECR and Lambda."
        result.add(
            ctx.resource(
                "inspector",
                name=account_name(ctx.api_region),
                id=f"{ctx.account_id}/{ctx.api_region}",
                compliant=compliant,
                reason=reason,
                details={
                    "status": overall,
                    "scan_types": scans,
                    "error_code": (status.get("state") or {}).get("errorCode"),
                },
            )
        )
        if not compliant:
            result.note("Verify that no external vulnerability scanning service is used instead.")
        return result
