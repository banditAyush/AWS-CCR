"""CloudTrail logging evaluation (owner: CT-04; reused by IAM-17).

A region is covered when at least one trail that applies to it (homed in the
region, or multi-region) is logging and records management events (D-031).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.services.ct.collector import CloudTrailCollector


@dataclass
class TrailState:
    trail: dict[str, Any]
    is_logging: bool | None = None
    management_events: bool | None = None
    error: AwsCallError | None = None

    @property
    def arn(self) -> str:
        return str(self.trail.get("TrailARN", ""))

    @property
    def name(self) -> str:
        return str(self.trail.get("Name", self.arn))

    @property
    def home_region(self) -> str:
        return str(self.trail.get("HomeRegion", ""))

    @property
    def effective(self) -> bool:
        return bool(self.is_logging) and bool(self.management_events)

    def details(self) -> dict[str, Any]:
        t = self.trail
        return {
            "home_region": t.get("HomeRegion"),
            "is_multi_region": t.get("IsMultiRegionTrail"),
            "is_organization_trail": t.get("IsOrganizationTrail"),
            "include_global_service_events": t.get("IncludeGlobalServiceEvents"),
            "s3_bucket": t.get("S3BucketName"),
            "is_logging": self.is_logging,
            "management_events": self.management_events,
        }


@dataclass
class RegionCoverage:
    region: str
    trails: list[TrailState] = field(default_factory=list)

    @property
    def covering(self) -> list[TrailState]:
        return [t for t in self.trails if t.effective]

    @property
    def covered(self) -> bool:
        return bool(self.covering)

    @property
    def errors(self) -> list[AwsCallError]:
        return [t.error for t in self.trails if t.error is not None]


def records_management_events(selectors: dict[str, Any]) -> bool:
    """True if basic or advanced event selectors include management events."""
    advanced = selectors.get("AdvancedEventSelectors") or []
    for sel in advanced:
        for f in sel.get("FieldSelectors", []):
            if f.get("Field") == "eventCategory" and "Management" in (f.get("Equals") or []):
                return True
    basic = selectors.get("EventSelectors")
    if not basic and not advanced:
        # CloudTrail always returns at least the default selector (all management
        # events) and cannot store an empty list, so none at all means the default (D-033).
        return True
    return any(s.get("IncludeManagementEvents", True) for s in basic or [])


def applies_to(trail: dict[str, Any], region: str) -> bool:
    return bool(trail.get("IsMultiRegionTrail")) or trail.get("HomeRegion") == region


def region_coverage(collector: CloudTrailCollector, region: str) -> RegionCoverage:
    """Evaluate every trail applying to ``region``. Per-trail failures are kept, not raised."""
    cov = RegionCoverage(region=region)
    for trail in collector.trails():
        if not applies_to(trail, region):
            continue
        state = TrailState(trail=trail)
        try:
            state.is_logging = bool(collector.trail_status(trail).get("IsLogging"))
            state.management_events = records_management_events(collector.event_selectors(trail))
        except AwsCallError as exc:
            state.error = exc
        cov.trails.append(state)
    return cov


def global_service_trails(collector: CloudTrailCollector) -> list[TrailState]:
    """Every trail in the account that includes global service events, with its state."""
    out = []
    for trail in collector.all_trails():
        if not trail.get("IncludeGlobalServiceEvents"):
            continue
        state = TrailState(trail=trail)
        try:
            state.is_logging = bool(collector.trail_status(trail).get("IsLogging"))
            state.management_events = records_management_events(collector.event_selectors(trail))
        except AwsCallError as exc:
            state.error = exc
        out.append(state)
    return out
