"""SNS-02: SNS Topic Publicly Accessible for Publishing/Subscription.

Vulnerable when the topic policy has an Allow statement for Principal "*"
without any condition (D-043 definition) whose actions include SNS:Publish,
SNS:Subscribe or SNS:Receive (wildcards and NotAction count).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.sns.collector import SnsCollector
from awsccr.services.sns.common import Verdict, each_topic, policy_document
from awsccr.shared.iam_policy import allows_action, statements
from awsccr.shared.s3 import is_public_principal

ACTIONS = ("SNS:Publish", "SNS:Subscribe", "SNS:Receive")


def public_actions(doc: Any) -> dict[str, list[str]]:
    """Statement label -> public publish/subscribe actions it grants unconditionally."""
    found: dict[str, list[str]] = {}
    for i, stmt in enumerate(statements(doc)):
        if stmt.get("Effect") != "Allow" or stmt.get("Condition"):
            continue
        if not is_public_principal(stmt.get("Principal")):
            continue
        granted = [a for a in ACTIONS if allows_action({"Statement": [stmt]}, a)]
        if granted:
            found[str(stmt.get("Sid") or f"statement {i}")] = granted
    return found


class SnsTopicPubliclyAccessibleForPublishingSubscription(Check):
    id = "SNS-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(sns: SnsCollector, arn: str, attrs: dict[str, str]) -> Verdict:
            doc = policy_document(attrs)
            if doc is None:
                return False, "Topic policy could not be parsed; review manually.", {}
            found = public_actions(doc)
            details: dict[str, Any] = {"public_statements": found}
            if found:
                actions = sorted({a for acts in found.values() for a in acts})
                return (
                    False,
                    f"Topic policy lets anyone {', '.join(actions)} without conditions "
                    f"({', '.join(found)}).",
                    details,
                )
            return True, "No unconditional public Publish/Subscribe/Receive grant.", details

        return each_topic(ctx, ctx.result(), evaluate)
