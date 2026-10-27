"""CloudTrail API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core import aws_helpers
from awsccr.core.collector import Collector


class CloudTrailCollector(Collector):
    service = "cloudtrail"

    def trails(self) -> list[dict[str, Any]]:
        """Trails that apply to this region, including multi-region trails homed elsewhere."""
        return self.memo(
            "trails",
            lambda: list(
                self.call("describe_trails", includeShadowTrails=True).get("trailList", [])
            ),
        )

    def all_trails(self) -> list[dict[str, Any]]:
        """Every trail in the account, each described in its home region.

        ListTrails returns the account's trails in all regions (D-044).
        """

        def fetch() -> list[dict[str, Any]]:
            by_region: dict[str, list[str]] = {}
            for t in self.paginate("list_trails", "Trails"):
                by_region.setdefault(str(t.get("HomeRegion") or self.region), []).append(
                    str(t["TrailARN"])
                )
            trails: list[dict[str, Any]] = []
            for region, arns in sorted(by_region.items()):
                resp = aws_helpers.call(
                    self.client(region=region),
                    "describe_trails",
                    trailNameList=arns,
                    includeShadowTrails=True,
                )
                trails.extend(resp.get("trailList", []))
            return trails

        return self.memo("all_trails", fetch)

    def _home_call(self, trail: dict[str, Any], method: str, **kwargs: Any) -> dict[str, Any]:
        """Per-trail calls go to the trail's home region (shadow trails live elsewhere)."""
        region = str(trail.get("HomeRegion") or self.region)
        return aws_helpers.call(self.client(region=region), method, **kwargs)

    def trail_status(self, trail: dict[str, Any]) -> dict[str, Any]:
        arn = trail["TrailARN"]
        return self.memo(
            ("status", arn), lambda: self._home_call(trail, "get_trail_status", Name=arn)
        )

    def event_selectors(self, trail: dict[str, Any]) -> dict[str, Any]:
        arn = trail["TrailARN"]
        return self.memo(
            ("selectors", arn),
            lambda: self._home_call(trail, "get_event_selectors", TrailName=arn),
        )
