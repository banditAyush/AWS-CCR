"""CloudFront API access (global; the collector lives in the home region)."""

from __future__ import annotations

from typing import Any

from awsccr.core import aws_helpers
from awsccr.core.collector import Collector


class CloudFrontCollector(Collector):
    service = "cloudfront"

    def distributions(self) -> list[dict[str, Any]]:
        def fetch() -> list[dict[str, Any]]:
            items: list[dict[str, Any]] = []
            for page in self.pages("list_distributions"):
                items.extend(page.get("DistributionList", {}).get("Items", []) or [])
            return items

        return self.memo("distributions", fetch)

    def distribution_config(self, dist_id: str) -> dict[str, Any]:
        return self.memo(
            ("config", dist_id),
            lambda: dict(
                self.call("get_distribution_config", Id=dist_id).get("DistributionConfig", {})
            ),
        )

    def log_delivery_resources(self) -> set[str]:
        """Resource ARNs with a CloudWatch Logs delivery source (standard logging v2).

        CloudFront delivery sources live in us-east-1.
        """

        def fetch() -> set[str]:
            sources = aws_helpers.paginate(
                self.client("logs", region="us-east-1"),
                "describe_delivery_sources",
                "deliverySources",
            )
            return {str(a) for s in sources for a in s.get("resourceArns", [])}

        return self.memo("log_delivery", fetch)
