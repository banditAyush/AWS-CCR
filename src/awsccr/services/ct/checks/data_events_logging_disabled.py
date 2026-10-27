"""CT-08: Data Events logging disabled (basic DataResources or advanced Data selectors)."""

from __future__ import annotations

from typing import Any, ClassVar

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult, Scope
from awsccr.services.ct.collector import CloudTrailCollector
from awsccr.services.ct.common import Verdict, evaluate_trails


def data_event_types(selectors: dict[str, Any]) -> list[str]:
    types: set[str] = set()
    for sel in selectors.get("EventSelectors") or []:
        types.update(str(d.get("Type")) for d in sel.get("DataResources") or [])
    for sel in selectors.get("AdvancedEventSelectors") or []:
        fields = {f.get("Field"): f.get("Equals") or [] for f in sel.get("FieldSelectors", [])}
        if "Data" in fields.get("eventCategory", []):
            types.update(str(t) for t in fields.get("resources.type", []) or ["(any)"])
    return sorted(types)


def verdict(ct: CloudTrailCollector, trail: dict[str, Any]) -> Verdict:
    types = data_event_types(ct.event_selectors(trail))
    details = {"data_event_resource_types": types}
    if types:
        return True, f"Logs data events: {', '.join(types)}.", details
    return False, "No data events are logged.", details


class DataEventsLoggingDisabled(Check):
    id = "CT-08"
    scope: ClassVar[Scope | None] = Scope.GLOBAL  # per trail, once per account (D-044)

    def run(self, ctx: CheckContext) -> CheckResult:
        return evaluate_trails(ctx, ctx.result(), verdict)
