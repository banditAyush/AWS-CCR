"""SQS-02: SQS Queue exposed.

The queue policy allows Principal "*" without a condition ("Queue URL publicly
accessible"), or grants principals in other accounts (flagged as cross-account,
rating left to the reviewer).
"""

from __future__ import annotations

import json
from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.sqs.common import Verdict, each_queue
from awsccr.shared.resource_policy import findings

PUBLIC = "Queue URL publicly accessible"


class SqsQueueExposed(Check):
    id = "SQS-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(attrs: dict[str, str]) -> Verdict:
            text = attrs.get("Policy")
            if not text:
                return (
                    True,
                    "No queue policy; access limited to this account.",
                    {"has_policy": False},
                )
            try:
                doc = json.loads(text)
            except ValueError:
                doc = None
            public, foreign = findings(doc, ctx.account_id)
            details: dict[str, Any] = {
                "has_policy": True,
                "public_unconditional_statements": public,
                "foreign_accounts": foreign,
            }
            parts = []
            if public:
                details["rating_condition"] = PUBLIC
                parts.append(f"allows Principal * without conditions ({', '.join(public)})")
            if foreign:
                parts.append(f"grants other accounts: {', '.join(foreign)}")
            if parts:
                return False, "Queue policy " + "; ".join(parts) + ".", details
            return True, "Queue policy limits access to this account or uses conditions.", details

        result = each_queue(ctx, evaluate)
        if any(not r.compliant and "rating_condition" not in r.details for r in result.resources):
            result.note("Cross-account-only queues have no rating condition; reviewer chooses.")
        return result
