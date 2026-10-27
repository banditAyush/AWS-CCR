"""MQ-02: Outdated Broker engine version in use.

Outdated when Amazon MQ offers a newer version of the same engine
(DescribeBrokerEngineTypes); an unlisted version is unsupported (D-049).
"""

from __future__ import annotations

import re
from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.mq.collector import MqCollector
from awsccr.services.mq.common import Verdict, each_broker


def version_key(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", version))


def verdict(mq: MqCollector, broker: dict[str, Any]) -> Verdict:
    current = str(broker.get("EngineVersion"))
    offered = mq.engine_versions(str(broker.get("EngineType")))
    newer = sorted((v for v in offered if version_key(v) > version_key(current)), key=version_key)
    details = {"available_versions": offered, "newer_versions": newer}
    if offered and current not in offered and not newer:
        return True, f"{current} is current.", details
    if current not in offered:
        return False, f"{current} is no longer offered by Amazon MQ.", details
    if newer:
        return False, f"{current} is outdated; newer: {', '.join(newer)}.", details
    return True, f"{current} is the latest offered version.", details


class OutdatedBrokerEngineVersionInUse(Check):
    id = "MQ-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        return each_broker(ctx, ctx.result(), verdict)
