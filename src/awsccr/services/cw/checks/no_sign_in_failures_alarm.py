"""CW-03: No Sign-in failures alarm (CIS CloudWatch monitoring).

The metric filter must match ConsoleLogin events with errorMessage
"Failed authentication"; the trail must include global service events
(console sign-in is a global service event). See ``cw/common.py``.
"""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.cw.common import AlarmSpec, evaluate_alarm, has_term


def matches(pattern: str) -> bool:
    return has_term(pattern, "eventName", "ConsoleLogin") and has_term(
        pattern, "errorMessage", "Failed authentication"
    )


SPEC = AlarmSpec(label="Console sign-in failures", matches=matches, needs_global_events=True)


class NoSignInFailuresAlarm(Check):
    id = "CW-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        return evaluate_alarm(ctx, ctx.result(), SPEC, "cloudwatch-cis-alarm")
