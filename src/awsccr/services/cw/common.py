"""CIS-style "metric filter + alarm" evaluation shared by CW-02 and CW-03.

For the task region, every CloudTrail trail that covers the region and sends
to CloudWatch Logs is examined. The region is compliant when at least one such
trail is logging (and, where needed, includes global service events), its log
group has a metric filter whose pattern matches, an alarm watches the filter's
metric with actions enabled, and an alarm action is an SNS topic with at least
one confirmed subscription (CIS 4.x audit procedure).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ct.collector import CloudTrailCollector
from awsccr.services.cw.collector import CwCollector
from awsccr.services.sns.collector import SnsCollector, topic_region

LOG_GROUP_ARN = re.compile(r"^arn:[^:]+:logs:([^:]+):(\d*):log-group:([^:]+)")

# Stages a trail can reach; the highest one explains a failure.
STAGES = (
    "No trail covering this region delivers to CloudWatch Logs.",
    "No trail covering this region that delivers to CloudWatch Logs is logging{extra}.",
    "No metric filter for {label} on log group(s): {groups}.",
    "Metric filter(s) {filters} exist but no alarm watches their metric.",
    "Alarm(s) {alarms} have actions disabled or no ALARM action.",
    "Alarm(s) {alarms} have no SNS topic with a confirmed subscription.",
)


@dataclass(frozen=True)
class AlarmSpec:
    label: str  # e.g. "CloudTrail configuration changes"
    matches: Callable[[str], bool]  # filter pattern -> matches the CIS requirement
    needs_global_events: bool = False


def squash(pattern: str) -> str:
    return re.sub(r"\s+", "", pattern or "")


def has_term(pattern: str, field: str, value: str) -> bool:
    """True if the filter pattern tests ``$.<field> = <value>`` (quotes and spaces optional)."""
    text = squash(pattern)
    target = re.escape(squash(value))
    return re.search(rf'\$\.{re.escape(field)}="?{target}(?:"|(?![A-Za-z0-9]))', text) is not None


@dataclass
class TrailOutcome:
    stage: int
    info: dict[str, Any]


def _trail_outcome(ctx: CheckContext, spec: AlarmSpec, trail: dict[str, Any]) -> TrailOutcome:
    ct = ctx.collector(CloudTrailCollector)
    info: dict[str, Any] = {
        "trail": trail.get("Name"),
        "trail_arn": trail.get("TrailARN"),
        "log_group_arn": trail.get("CloudWatchLogsLogGroupArn"),
    }
    logging = bool(ct.trail_status(trail).get("IsLogging"))
    info["is_logging"] = logging
    info["include_global_service_events"] = trail.get("IncludeGlobalServiceEvents")
    if not logging or (spec.needs_global_events and not trail.get("IncludeGlobalServiceEvents")):
        return TrailOutcome(1, info)
    m = LOG_GROUP_ARN.match(str(trail.get("CloudWatchLogsLogGroupArn")))
    if not m:
        return TrailOutcome(2, info)
    region, group = m.group(1), m.group(3)
    info["log_group"] = group
    cw = ctx.collector(CwCollector, region=region)
    filters = [f for f in cw.metric_filters(group) if spec.matches(str(f.get("filterPattern")))]
    info["matching_filters"] = [f.get("filterName") for f in filters]
    if not filters:
        return TrailOutcome(2, info)
    alarms: dict[str, dict[str, Any]] = {}
    for f in filters:
        for t in f.get("metricTransformations", []):
            for alarm in cw.alarms_for_metric(str(t["metricName"]), str(t["metricNamespace"])):
                alarms[str(alarm["AlarmName"])] = alarm
    info["alarms"] = sorted(alarms)
    if not alarms:
        return TrailOutcome(3, info)
    active = [a for a in alarms.values() if a.get("ActionsEnabled") and a.get("AlarmActions")]
    if not active:
        return TrailOutcome(4, info)
    notified: list[str] = []
    for alarm in active:
        for action in alarm.get("AlarmActions", []):
            region_of_topic = topic_region(str(action))
            if region_of_topic is None:
                continue
            sns = ctx.collector(SnsCollector, region=region_of_topic)
            if sns.confirmed_subscriptions(str(action)):
                notified.append(str(alarm["AlarmName"]))
                break
    info["alarms_with_subscribed_topic"] = notified
    return TrailOutcome(6 if notified else 5, info)


def evaluate_alarm(
    ctx: CheckContext, result: CheckResult, spec: AlarmSpec, resource_type: str
) -> CheckResult:
    """Add one resource for the region; errors without a compliant trail add none."""
    trails = [
        t for t in ctx.collector(CloudTrailCollector).trails() if t.get("CloudWatchLogsLogGroupArn")
    ]
    outcomes: list[TrailOutcome] = []
    errored = False
    for trail in trails:
        try:
            outcomes.append(_trail_outcome(ctx, spec, trail))
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            errored = True
    best = max(outcomes, key=lambda o: o.stage, default=TrailOutcome(0, {}))
    compliant = best.stage == len(STAGES)
    if errored and not compliant:
        return result  # undecidable: the recorded error makes the check ERROR
    if compliant:
        reason = (
            f"Alarm {', '.join(best.info['alarms_with_subscribed_topic'])} on trail "
            f"{best.info['trail']} notifies a subscribed SNS topic."
        )
    else:
        at = [o.info for o in outcomes if o.stage == best.stage]
        reason = STAGES[best.stage].format(
            label=spec.label,
            extra=" with global service events" if spec.needs_global_events else "",
            groups=", ".join(sorted({str(i.get("log_group")) for i in at})),
            filters=", ".join(sorted({str(f) for i in at for f in i.get("matching_filters", [])})),
            alarms=", ".join(sorted({str(a) for i in at for a in i.get("alarms", [])})),
        )
    result.add(
        ctx.resource(
            resource_type,
            name=f"{spec.label} alarm",
            id=f"{ctx.account_id}:{ctx.region}:{ctx.entry.check_id}",
            compliant=compliant,
            reason=reason,
            details={"trails": [o.info for o in outcomes]},
        )
    )
    return result
