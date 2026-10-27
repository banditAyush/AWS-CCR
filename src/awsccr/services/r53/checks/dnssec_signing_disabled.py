"""R53-02: DNSSEC signing disabled.

Public hosted zones only (Route 53 does not sign private zones). Signing is
enabled when GetDNSSEC reports ServeSignature SIGNING.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.r53.collector import R53Collector, zone_id
from awsccr.services.r53.common import Verdict, each_zone, is_private


class DnssecSigningDisabled(Check):
    id = "R53-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(r53: R53Collector, zone: dict[str, Any]) -> Verdict | None:
            if is_private(zone):
                return None
            resp = r53.dnssec(zone_id(zone))
            status = str((resp.get("Status") or {}).get("ServeSignature") or "UNKNOWN")
            details = {
                "serve_signature": status,
                "key_signing_keys": [k.get("Name") for k in resp.get("KeySigningKeys", [])],
            }
            if status == "SIGNING":
                return True, "DNSSEC signing is enabled.", details
            return False, f"DNSSEC signing is not enabled (ServeSignature {status}).", details

        result = each_zone(
            ctx, ctx.result(), evaluate, "private hosted zone(s) skipped: DNSSEC is public only."
        )
        if not result.resources and not result.errors:
            result.note("No public hosted zones in the account.")
        return result
