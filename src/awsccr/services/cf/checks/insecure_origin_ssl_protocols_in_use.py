"""CF-01: Insecure Origin SSL Protocols in use (custom origins)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.cf.collector import CloudFrontCollector
from awsccr.services.cf.common import Verdict, each_distribution, origins

INSECURE = ("SSLv3", "TLSv1", "TLSv1.1")


def verdict(_: CloudFrontCollector, dist: dict[str, Any]) -> Verdict | None:
    findings = []
    custom = [o for o in origins(dist) if o.get("CustomOriginConfig")]
    for origin in custom:
        cfg = origin["CustomOriginConfig"]
        protos = list((cfg.get("OriginSslProtocols") or {}).get("Items") or [])
        bad = [p for p in protos if p in INSECURE]
        findings.append(
            {
                "origin": origin.get("Id"),
                "protocols": protos,
                "insecure": bad,
                "origin_protocol_policy": cfg.get("OriginProtocolPolicy"),
            }
        )
    if not custom:
        return None  # S3 origins use AWS-managed TLS
    bad_origins = [f"{f['origin']} ({', '.join(f['insecure'])})" for f in findings if f["insecure"]]
    details = {"custom_origins": findings}
    if bad_origins:
        return False, "Origins allow insecure protocols: " + "; ".join(bad_origins) + ".", details
    return True, "Custom origins allow TLSv1.2 or later only.", details


class InsecureOriginSslProtocolsInUse(Check):
    id = "CF-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = each_distribution(ctx, ctx.result(), verdict)
        if not result.resources and not result.errors:
            result.note("No distributions with custom origins.")
        return result
