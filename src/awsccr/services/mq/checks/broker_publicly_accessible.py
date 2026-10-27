"""MQ-04: Broker publicly accessible."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.mq.collector import MqCollector
from awsccr.services.mq.common import Verdict, each_broker


def verdict(_: MqCollector, broker: dict[str, Any]) -> Verdict:
    public = bool(broker.get("PubliclyAccessible"))
    details = {
        "publicly_accessible": public,
        "endpoints": [
            e for i in broker.get("BrokerInstances") or [] for e in i.get("Endpoints", [])
        ],
    }
    return not public, f"Broker is {'publicly accessible' if public else 'private'}.", details


class BrokerPubliclyAccessible(Check):
    id = "MQ-04"

    def run(self, ctx: CheckContext) -> CheckResult:
        return each_broker(ctx, ctx.result(), verdict)
