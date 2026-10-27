"""GUARDDUTY-01: GuardDuty Not Enabled.

Vulnerable when the region has no detector, or the detector is not ENABLED.
The tracker condition asks the reviewer to verify that no external threat
detection service is used instead.
"""

from __future__ import annotations

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.guardduty.collector import GuardDutyCollector


class GuardDutyNotEnabled(Check):
    id = "GUARDDUTY-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        gd = ctx.collector(GuardDutyCollector)
        ids = gd.detector_ids()
        if not ids:
            result.add(
                ctx.resource(
                    "guardduty",
                    name=f"GuardDuty ({ctx.api_region})",
                    id=f"{ctx.account_id}/{ctx.api_region}",
                    compliant=False,
                    reason="GuardDuty has no detector in this region (not enabled).",
                    details={"detectors": 0},
                )
            )
        for detector_id in ids:
            try:
                detector = gd.detector(detector_id)
            except AwsCallError as exc:
                ctx.record_error(result, exc)
                continue
            status = str(detector.get("Status") or "UNKNOWN")
            features = {str(f.get("Name")): f.get("Status") for f in detector.get("Features") or []}
            result.add(
                ctx.resource(
                    "guardduty-detector",
                    name=f"GuardDuty detector {detector_id}",
                    id=detector_id,
                    arn=ctx.arn("guardduty", f"detector/{detector_id}"),
                    compliant=status == "ENABLED",
                    reason=f"GuardDuty detector status is {status}.",
                    details={
                        "status": status,
                        "finding_publishing_frequency": detector.get("FindingPublishingFrequency"),
                        "features": features,
                    },
                )
            )
        if result.vulnerable_resources:
            result.note("Verify that no external threat detection service is used instead.")
        return result
