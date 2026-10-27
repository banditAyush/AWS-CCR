"""CT-10: Management Event logging disabled (per trail).

Uses the same selector reading as CT-04 (shared/cloudtrail.py). Write-only
management events are compliant but recorded in the details.
"""

from __future__ import annotations

from typing import Any, ClassVar

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult, Scope
from awsccr.services.ct.collector import CloudTrailCollector
from awsccr.services.ct.common import Verdict, evaluate_trails
from awsccr.shared.cloudtrail import records_management_events


def verdict(ct: CloudTrailCollector, trail: dict[str, Any]) -> Verdict:
    selectors = ct.event_selectors(trail)
    on = records_management_events(selectors)
    rw = sorted(
        {
            str(s.get("ReadWriteType"))
            for s in selectors.get("EventSelectors") or []
            if s.get("IncludeManagementEvents", True)
        }
    )
    details = {"management_events": on, "read_write_type": rw}
    if on:
        return True, "Management events are recorded.", details
    return False, "Management events are not recorded.", details


class ManagementEventLoggingDisabled(Check):
    id = "CT-10"
    scope: ClassVar[Scope | None] = Scope.GLOBAL  # per trail, once per account (D-044)

    def run(self, ctx: CheckContext) -> CheckResult:
        return evaluate_trails(ctx, ctx.result(), verdict)
