"""CW-02: No CloudTrail config changes Alarm Present (CIS CloudWatch monitoring).

The metric filter must cover CreateTrail, UpdateTrail, DeleteTrail,
StartLogging and StopLogging; see ``cw/common.py`` for the full chain.
"""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.cw.common import AlarmSpec, evaluate_alarm, has_term

EVENTS = ("CreateTrail", "UpdateTrail", "DeleteTrail", "StartLogging", "StopLogging")


def matches(pattern: str) -> bool:
    return all(has_term(pattern, "eventName", e) for e in EVENTS)


SPEC = AlarmSpec(label="CloudTrail configuration changes", matches=matches)


class NoCloudtrailConfigChangesAlarmPresent(Check):
    id = "CW-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        return evaluate_alarm(ctx, ctx.result(), SPEC, "cloudwatch-cis-alarm")
