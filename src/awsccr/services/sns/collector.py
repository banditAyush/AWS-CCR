"""SNS API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.collector import Collector

NOT_FOUND = "NotFound"
UNCONFIRMED = frozenset({"PendingConfirmation", "Deleted", ""})


def topic_region(arn: str) -> str | None:
    parts = arn.split(":")
    return parts[3] if len(parts) > 5 and parts[2] == "sns" else None


def topic_name(arn: str) -> str:
    return arn.rsplit(":", 1)[-1]


class SnsCollector(Collector):
    service = "sns"

    def topics(self) -> list[str]:
        """Topic ARNs in the region."""
        return self.memo(
            "topics", lambda: [str(t["TopicArn"]) for t in self.paginate("list_topics", "Topics")]
        )

    def attributes(self, arn: str) -> dict[str, str]:
        return self.memo(
            ("attrs", arn),
            lambda: {
                str(k): str(v)
                for k, v in self.call("get_topic_attributes", TopicArn=arn)
                .get("Attributes", {})
                .items()
            },
        )

    def subscriptions(self, arn: str) -> list[dict[str, Any]] | None:
        """Subscriptions of a topic, or None if the topic does not exist."""

        def fetch() -> list[dict[str, Any]] | None:
            try:
                return self.paginate("list_subscriptions_by_topic", "Subscriptions", TopicArn=arn)
            except AwsCallError as exc:
                if exc.code == NOT_FOUND:
                    return None
                raise

        return self.memo(("subs", arn), fetch)

    def confirmed_subscriptions(self, arn: str) -> int | None:
        """Number of confirmed subscriptions, or None if the topic does not exist."""
        subs = self.subscriptions(arn)
        if subs is None:
            return None
        return sum(1 for s in subs if str(s.get("SubscriptionArn") or "") not in UNCONFIRMED)
