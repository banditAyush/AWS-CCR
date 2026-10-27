"""ACM-02: Transparency Logging disabled.

Applies to public (AMAZON_ISSUED) certificates only: imported certificates
are logged by their issuing CA and private (PRIVATE) certificates are never
logged. A certificate whose preference is not reported is flagged for the
reviewer (conservative; ACM normally reports it).
"""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.acm.collector import AcmCollector
from awsccr.services.acm.common import cert_resource


class TransparencyLoggingDisabled(Check):
    id = "ACM-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        certs = ctx.collector(AcmCollector).certificates()
        public = [c for c in certs if c.get("Type") == "AMAZON_ISSUED"]
        if not public:
            result.note("No public (Amazon issued) ACM certificates in this region.")
        if len(certs) > len(public):
            result.note(
                f"{len(certs) - len(public)} imported or private certificate(s) skipped: "
                "transparency logging applies to Amazon issued certificates only."
            )
        for cert in public:
            pref = (cert.get("Options") or {}).get("CertificateTransparencyLoggingPreference")
            on = pref == "ENABLED"
            if pref is None:
                reason = "Transparency logging preference not reported; review manually."
            else:
                reason = f"Certificate transparency logging is {'enabled' if on else 'disabled'}."
            result.add(cert_resource(ctx, cert, on, reason, {"transparency_logging": pref}))
        return result
