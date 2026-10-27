"""MQ-01: Version Upgrade Disabled (AutoMinorVersionUpgrade)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.mq.collector import MqCollector
from awsccr.services.mq.common import Verdict, each_broker


def verdict(_: MqCollector, broker: dict[str, Any]) -> Verdict:
    on = bool(broker.get("AutoMinorVersionUpgrade"))
    return (
        on,
        f"Automatic minor version upgrade is {'enabled' if on else 'disabled'}.",
        {"auto_minor_version_upgrade": on},
    )


class VersionUpgradeDisabled(Check):
    id = "MQ-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        return each_broker(ctx, ctx.result(), verdict)
