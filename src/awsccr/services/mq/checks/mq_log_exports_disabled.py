"""MQ-03: MQ Log Exports Disabled (general logs; audit logs too for ActiveMQ)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.mq.collector import MqCollector
from awsccr.services.mq.common import Verdict, each_broker


def verdict(_: MqCollector, broker: dict[str, Any]) -> Verdict:
    logs = broker.get("Logs") or {}
    wanted = ["General"] + (
        ["Audit"] if str(broker.get("EngineType")).upper() == "ACTIVEMQ" else []
    )
    missing = [k for k in wanted if not logs.get(k)]
    details = {"general": bool(logs.get("General")), "audit": bool(logs.get("Audit"))}
    if missing:
        return False, f"Log export to CloudWatch disabled: {', '.join(missing).lower()}.", details
    return True, "Broker logs are exported to CloudWatch Logs.", details


class MqLogExportsDisabled(Check):
    id = "MQ-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        return each_broker(ctx, ctx.result(), verdict)
