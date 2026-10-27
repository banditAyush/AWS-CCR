"""ACM-01: Expired Certificate Present.

Every certificate whose status is EXPIRED or whose NotAfter is in the past,
in use or not (an unused expired certificate is still reported).
"""

from __future__ import annotations

from awsccr.core import clock
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.acm.collector import AcmCollector
from awsccr.services.acm.common import cert_resource


class ExpiredCertificatePresent(Check):
    id = "ACM-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        certs = ctx.collector(AcmCollector).certificates()
        if not certs:
            result.note("No ACM certificates in this region.")
        for cert in certs:
            not_after = clock.parse_timestamp(cert.get("NotAfter"))
            days = None if not_after is None else (not_after - clock.now()).total_seconds() / 86400
            expired = cert.get("Status") == "EXPIRED" or (days is not None and days < 0)
            if expired:
                reason = (
                    f"Certificate expired {int(-days)} day(s) ago."
                    if days is not None and days < 0
                    else "Certificate status is EXPIRED."
                )
            elif days is None:
                reason = f"Certificate has no expiry date (status {cert.get('Status')})."
            else:
                reason = f"Certificate expires in {int(days)} day(s)."
            in_use = bool(cert.get("InUseBy"))
            if expired:
                reason += " In use." if in_use else " Not in use."
            details = {"days_to_expiry": None if days is None else round(days, 1)}
            result.add(cert_resource(ctx, cert, not expired, reason, details))
        return result
