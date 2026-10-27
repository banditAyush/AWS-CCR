"""Amazon GuardDuty API access (regional)."""

from __future__ import annotations

from typing import Any

from awsccr.core.collector import Collector


class GuardDutyCollector(Collector):
    service = "guardduty"

    def detector_ids(self) -> list[str]:
        return self.memo(
            "detector_ids",
            lambda: [str(d) for d in self.paginate("list_detectors", "DetectorIds")],
        )

    def detector(self, detector_id: str) -> dict[str, Any]:
        return self.memo(
            ("detector", detector_id),
            lambda: self.call("get_detector", DetectorId=detector_id),
        )
