"""INSPECTOR-02: Inspector exclusions.

Inspector (v2) equivalents of Classic "exclusions": resources Inspector
knows about but does not scan (coverage scan status INACTIVE, for example
EXCLUDED_BY_TAG, UNMANAGED_EC2_INSTANCE, UNSUPPORTED_OS) and suppression rules
(filters with action SUPPRESS) that hide findings. Each is a vulnerable
resource; with none, the region is one compliant resource. Not applicable
when Inspector is not enabled (INSPECTOR-01 reports that).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.inspector.collector import InspectorCollector
from awsccr.services.inspector.common import account_name, state


def _coverage_name(item: dict[str, Any]) -> str:
    rid = str(item.get("resourceId", ""))
    return f"{item.get('resourceType', 'resource')} {rid}"


class InspectorExclusions(Check):
    id = "INSPECTOR-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        inspector = ctx.collector(InspectorCollector)
        overall = state(inspector.account_status())
        if overall != "ENABLED":
            result.note(f"Amazon Inspector is not enabled (status {overall}); see INSPECTOR-01.")
            return result
        for item in inspector.inactive_coverage():
            if item.get("accountId") not in (None, ctx.account_id):
                continue  # delegated administrator view: other accounts are reviewed there
            scan = item.get("scanStatus") or {}
            reason_code = str(scan.get("reason") or "unknown")
            rid = str(item.get("resourceId", ""))
            result.add(
                ctx.resource(
                    "inspector-excluded-resource",
                    name=_coverage_name(item),
                    id=rid,
                    arn=rid if rid.startswith("arn:") else "",
                    compliant=False,
                    reason=f"Not scanned by Inspector ({item.get('scanType')}): {reason_code}.",
                    details={
                        "resource_type": item.get("resourceType"),
                        "scan_type": item.get("scanType"),
                        "scan_status_reason": reason_code,
                    },
                )
            )
        for rule in inspector.filters():
            if rule.get("action") != "SUPPRESS":
                continue
            criteria = sorted((rule.get("criteria") or {}).keys())
            result.add(
                ctx.resource(
                    "inspector-suppression-rule",
                    name=str(rule.get("name") or rule.get("arn")),
                    id=str(rule.get("arn", "")),
                    arn=str(rule.get("arn", "")),
                    compliant=False,
                    reason="Suppression rule hides findings matching: "
                    + (", ".join(criteria) or "all findings")
                    + ".",
                    details={
                        "criteria": rule.get("criteria"),
                        "description": rule.get("description"),
                        "reason": rule.get("reason"),
                        "owner_id": rule.get("ownerId"),
                    },
                )
            )
        if not result.resources:
            result.add(
                ctx.resource(
                    "inspector",
                    name=account_name(ctx.api_region),
                    id=f"{ctx.account_id}/{ctx.api_region}",
                    compliant=True,
                    reason="No unscanned resources and no suppression rules.",
                )
            )
        return result
