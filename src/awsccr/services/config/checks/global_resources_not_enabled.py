"""CONFIG-02: Global Resources not enabled.

Remark: global resources include IAM users, groups, roles and policies. Per
region: compliant when a recording recorder covers all four IAM types (all
supported types with includeGlobalResourceTypes, an inclusion list naming
them, or an exclusion list that does not exclude them). Every region is
evaluated: AWS recommends recording global types in one region only, so the
reviewer may accept other regions when one region records them (noted).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.config.common import add_region, recorders_with_status

GLOBAL_TYPES = ("AWS::IAM::User", "AWS::IAM::Group", "AWS::IAM::Role", "AWS::IAM::Policy")


def missing_global_types(group: dict[str, Any]) -> list[str]:
    """IAM resource types the recording group does not record."""
    strategy = str((group.get("recordingStrategy") or {}).get("useOnly") or "")
    excluded = set((group.get("exclusionByResourceTypes") or {}).get("resourceTypes") or [])
    if strategy == "EXCLUSION_BY_RESOURCE_TYPES":
        return [t for t in GLOBAL_TYPES if t in excluded]
    if group.get("allSupported") and strategy in ("", "ALL_SUPPORTED_RESOURCE_TYPES"):
        return [] if group.get("includeGlobalResourceTypes") else list(GLOBAL_TYPES)
    included = set(group.get("resourceTypes") or [])
    return [t for t in GLOBAL_TYPES if t not in included]


class GlobalResourcesNotEnabled(Check):
    id = "CONFIG-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        pairs = recorders_with_status(ctx)
        details: dict[str, Any] = {}
        covering = []
        for recorder, status in pairs:
            missing = missing_global_types(recorder.get("recordingGroup") or {})
            name = str(recorder.get("name"))
            details[name] = {"recording": bool(status.get("recording")), "missing": missing}
            if not missing and status.get("recording"):
                covering.append(name)
        if covering:
            compliant, reason = True, f"Recorder {', '.join(covering)} records IAM global types."
        elif not pairs:
            compliant, reason = False, "No configuration recorder in this region."
        elif any(not d["missing"] for d in details.values()):
            compliant, reason = False, "Recorder includes global types but is not recording."
        else:
            compliant = False
            missing = sorted({t for d in details.values() for t in d["missing"]})
            reason = f"Recorder does not record global resource types: {', '.join(missing)}."
        if not compliant:
            result.note(
                "Reviewer: global resource types need recording in one region only; "
                "accept this region if another region records them."
            )
        return add_region(
            ctx,
            result,
            "config-recorder",
            [r for r, _ in pairs],
            compliant,
            reason,
            {"by_recorder": details},
        )
