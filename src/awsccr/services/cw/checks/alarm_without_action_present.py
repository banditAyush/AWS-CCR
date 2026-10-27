"""CW-01: Alarm without action Present.

Metric and composite alarms. An alarm is vulnerable when its actions are
disabled or it has no action for the ALARM state (OK and INSUFFICIENT_DATA
actions alone do not notify anyone when the alarm fires).
"""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.cw.collector import CwCollector


class AlarmWithoutActionPresent(Check):
    id = "CW-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        alarms = ctx.collector(CwCollector).alarms()
        if not alarms:
            result.note("No CloudWatch alarms in this region.")
        for alarm in alarms:
            name = str(alarm["AlarmName"])
            enabled = bool(alarm.get("ActionsEnabled", True))
            actions = list(alarm.get("AlarmActions") or [])
            if not enabled:
                compliant, reason = False, "Alarm actions are disabled."
            elif not actions:
                compliant, reason = False, "Alarm has no action for the ALARM state."
            else:
                compliant, reason = True, f"Alarm has {len(actions)} ALARM action(s)."
            result.add(
                ctx.resource(
                    f"cloudwatch-{alarm['_kind']}-alarm",
                    name=name,
                    id=str(alarm.get("AlarmArn") or name),
                    arn=str(alarm.get("AlarmArn", "")),
                    compliant=compliant,
                    reason=reason,
                    details={
                        "actions_enabled": enabled,
                        "alarm_actions": actions,
                        "ok_actions": list(alarm.get("OKActions") or []),
                        "insufficient_data_actions": list(
                            alarm.get("InsufficientDataActions") or []
                        ),
                        "state": alarm.get("StateValue"),
                        "metric": alarm.get("MetricName"),
                        "namespace": alarm.get("Namespace"),
                    },
                )
            )
        return result
