"""CF-07: Field-level encryption disabled (partial).

Remark: only relevant when the application POSTs data. A behavior that allows
POST without a field-level encryption configuration is vulnerable; everything
else is left for manual review (D-048).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.cf.collector import CloudFrontCollector
from awsccr.services.cf.common import Verdict, behaviors, each_distribution


def verdict(_: CloudFrontCollector, dist: dict[str, Any]) -> Verdict:
    rows = []
    for b in behaviors(dist):
        methods = list((b.get("AllowedMethods") or {}).get("Items") or [])
        rows.append(
            {
                "path": b.get("PathPattern"),
                "allows_post": "POST" in methods,
                "field_level_encryption": b.get("FieldLevelEncryptionId") or None,
            }
        )
    bad = [str(r["path"]) for r in rows if r["allows_post"] and not r["field_level_encryption"]]
    details = {"behaviors": rows}
    if bad:
        return False, f"POST allowed without field-level encryption: {', '.join(bad)}.", details
    return True, "No POST behavior without field-level encryption.", details


class FieldLevelEncryptionDisabled(Check):
    id = "CF-07"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = each_distribution(ctx, ctx.result(), verdict)
        result.note("Confirm whether the application submits sensitive data with POST (remark).")
        return result
