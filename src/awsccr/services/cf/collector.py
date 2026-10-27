"""CloudFront API access (global; the collector lives in the home region)."""

from __future__ import annotations

from typing import Any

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
