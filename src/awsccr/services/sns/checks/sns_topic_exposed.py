"""SNS-03: SNS Topic Exposed.

Any action: the topic policy allows Principal "*" without any condition, or
names principals in other accounts (same definition as VPC-06 / KMS-02).
SNS-02 is the narrower publish/subscribe case.
"""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.sns.collector import SnsCollector
from awsccr.services.sns.common import Verdict, each_topic, policy_document
from awsccr.shared.resource_policy import findings


class SnsTopicExposed(Check):
    id = "SNS-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(sns: SnsCollector, arn: str, attrs: dict[str, str]) -> Verdict:
            doc = policy_document(attrs)
            if doc is None:
                return False, "Topic policy could not be parsed; review manually.", {}
            public, foreign = findings(doc, ctx.account_id)
            details = {"public_unconditional_statements": public, "foreign_accounts": foreign}
            parts = []
            if public:
                parts.append(f"allows Principal * without conditions ({', '.join(public)})")
            if foreign:
                parts.append(f"grants other accounts: {', '.join(foreign)}")
            if parts:
                return False, "Topic policy " + "; ".join(parts) + ".", details
            return True, "Topic policy limits access to this account or uses conditions.", details

        return each_topic(ctx, ctx.result(), evaluate)
