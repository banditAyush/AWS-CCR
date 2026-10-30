"""ACM-03: AWS ACM Certificates Renewal (30 days before expiration).

Every certificate that expires within ``acm_renewal_window_days`` (default 30)
or has already expired, and every certificate whose managed renewal has
failed, whatever its expiry. An issued certificate with no expiry date is
flagged, since its renewal state cannot be confirmed (D-071).
"""

from __future__ import annotations

from typing import Any

from awsccr.core import clock
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.acm.collector import AcmCollector
from awsccr.services.acm.common import cert_resource


class AwsAcmCertificatesRenewal30DaysBeforeExpiration(Check):
    id = "ACM-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        window = int(ctx.threshold("acm_renewal_window_days", 30))
        certs = ctx.collector(AcmCollector).certificates()
        if not certs:
            result.note("No ACM certificates in this region.")
        for cert in certs:
            compliant, reason, details = _evaluate(cert, window)
            result.add(cert_resource(ctx, cert, compliant, reason, details))
        return result


def _evaluate(cert: dict[str, Any], window: int) -> tuple[bool, str, dict[str, Any]]:
    status = cert.get("Status")
    renewal = cert.get("RenewalSummary") or {}
    renewal_status = renewal.get("RenewalStatus")
    eligibility = cert.get("RenewalEligibility")
    not_after = clock.parse_timestamp(cert.get("NotAfter"))
    days = None if not_after is None else (not_after - clock.now()).total_seconds() / 86400
    details: dict[str, Any] = {
        "days_to_expiry": None if days is None else round(days, 1),
        "renewal_window_days": window,
        "renewal_eligibility": eligibility,
        "renewal_status": renewal_status,
        "renewal_status_reason": renewal.get("RenewalStatusReason"),
    }
    problems: list[str] = []
    if status == "EXPIRED" or (days is not None and days < 0):
        problems.append(
            f"Certificate expired {int(-days)} day(s) ago."
            if days is not None and days < 0
            else "Certificate status is EXPIRED."
        )
    elif days is not None and days <= window:
        problems.append(f"Certificate expires in {int(days)} day(s) (window {window} days).")
    elif days is None and status == "ISSUED":
        problems.append("Issued certificate has no expiry date; renewal cannot be confirmed.")
    if renewal_status == "FAILED":
        problems.append("Managed renewal FAILED.")
    if problems:
        if eligibility == "INELIGIBLE":
            problems.append("Not eligible for managed renewal.")
        return False, " ".join(problems), details
    if days is None:
        return True, f"Certificate has no expiry date (status {status}).", details
    return (
        True,
        f"Certificate expires in {int(days)} day(s), outside the {window}-day window.",
        details,
    )
