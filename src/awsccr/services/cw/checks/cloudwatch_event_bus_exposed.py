"""CW-04: CloudWatch event bus exposed.

Remark: cross-account access to the event bus. Vulnerable when the bus policy
allows Principal "*" without any condition, or names principals in other
accounts (same definition as VPC-06 / KMS-02). ``arn:aws:iam::*:root`` is
treated as "*".
"""

from __future__ import annotations

import json
import re
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.cw.collector import CwCollector
from awsccr.shared.iam_policy import as_list, statements
from awsccr.shared.resource_policy import findings

ANY_ACCOUNT_ROOT = re.compile(r"^arn:[^:]+:iam::\*:root$")


def normalise(doc: Any) -> list[dict[str, Any]]:
    """Statements with ``arn:aws:iam::*:root`` principals rewritten to ``*``."""
    out = []
    for stmt in statements(doc):
        principal = stmt.get("Principal")
        if isinstance(principal, dict) and "AWS" in principal:
            aws = ["*" if ANY_ACCOUNT_ROOT.match(str(p)) else p for p in as_list(principal["AWS"])]
            stmt = {**stmt, "Principal": {**principal, "AWS": aws}}
        out.append(stmt)
    return out


class CloudwatchEventBusExposed(Check):
    id = "CW-04"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        cw = ctx.collector(CwCollector)
        buses = cw.event_buses()
        if not buses:
            result.note("No EventBridge event buses in this region.")
        for bus in buses:
            name = str(bus["Name"])
            try:
                text = cw.event_bus_policy(name)
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            details: dict[str, Any] = {"has_policy": bool(text)}
            parts: list[str] = []
            if text:
                try:
                    doc: Any = {"Statement": normalise(json.loads(text))}
                except ValueError:
                    doc = None
                    parts.append("could not be parsed (review manually)")
                public, foreign = findings(doc, ctx.account_id)
                details.update(public_unconditional_statements=public, foreign_accounts=foreign)
                if public:
                    parts.append(f"allows Principal * without conditions ({', '.join(public)})")
                if foreign:
                    parts.append(f"grants other accounts: {', '.join(foreign)}")
            if parts:
                reason = "Event bus policy " + "; ".join(parts) + "."
            elif text:
                reason = "Event bus policy limits access to this account or uses conditions."
            else:
                reason = "Event bus has no resource policy (same-account access only)."
            result.add(
                ctx.resource(
                    "eventbridge-event-bus",
                    name=name,
                    id=str(bus.get("Arn") or name),
                    arn=str(bus.get("Arn", "")),
                    compliant=not parts,
                    reason=reason,
                    details=details,
                )
            )
        return result
