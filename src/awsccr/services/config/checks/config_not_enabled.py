"""CONFIG-01: Config Not Enabled.

Per region: enabled when a configuration recorder exists, is recording, its
last status is not FAILURE, and a delivery channel exists. The rating row
"Verify no external service used for the same" is a reviewer step (note).
"""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.config.collector import ConfigCollector
from awsccr.services.config.common import add_region, recorders_with_status


class ConfigNotEnabled(Check):
    id = "CONFIG-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        pairs = recorders_with_status(ctx)
        channels = ctx.collector(ConfigCollector).delivery_channels()
        recording = [r for r, s in pairs if s.get("recording")]
        failed = [str(r.get("name")) for r, s in pairs if s.get("lastStatus") == "FAILURE"]
        problems = []
        if not pairs:
            problems.append("no configuration recorder")
        elif not recording:
            problems.append("configuration recorder is not recording")
        if failed:
            problems.append(f"recorder last status FAILURE ({', '.join(failed)})")
        if not channels:
            problems.append("no delivery channel")
        details = {
            "recording": [str(r.get("name")) for r in recording],
            "last_status": {str(r.get("name")): s.get("lastStatus") for r, s in pairs},
            "delivery_channels": [c.get("name") for c in channels],
        }
        if problems:
            result.note(
                "Reviewer: verify no external configuration-tracking service is used instead."
            )
            reason = "AWS Config is not enabled: " + "; ".join(problems) + "."
        else:
            reason = "AWS Config recorder is recording and has a delivery channel."
        return add_region(
            ctx, result, "config-recorder", [r for r, _ in pairs], not problems, reason, details
        )
