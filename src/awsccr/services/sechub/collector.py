"""Security Hub API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.collector import Collector

NOT_SUBSCRIBED = "InvalidAccessException"  # DescribeHub when Security Hub is not enabled


class SecurityHubCollector(Collector):
    service = "securityhub"

    def hub(self) -> dict[str, Any] | None:
        """The hub in this region, or None when the account is not subscribed."""

        def fetch() -> dict[str, Any] | None:
            try:
                resp = self.call("describe_hub")
            except AwsCallError as exc:
                if exc.code == NOT_SUBSCRIBED:
                    return None
                raise
            return dict(resp)

        return self.memo("hub", fetch)

    def enabled_standards(self) -> list[dict[str, Any]]:
        return self.memo(
            "standards",
            lambda: self.paginate("get_enabled_standards", "StandardsSubscriptions"),
        )
