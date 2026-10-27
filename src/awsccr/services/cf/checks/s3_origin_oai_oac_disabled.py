"""CF-06: S3 Origin OAI/OAC disabled (remark: only distributions with S3 origins).

S3 website endpoints cannot use OAI/OAC and need a public bucket, so they are
vulnerable too.
"""

from __future__ import annotations

import re
from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.cf.collector import CloudFrontCollector
from awsccr.services.cf.common import Verdict, each_distribution, origins

S3_REST = re.compile(r"\.s3[.-]([a-z0-9-]+\.)?amazonaws\.com(\.cn)?$")
S3_WEBSITE = re.compile(r"\.s3-website[.-]")


def verdict(_: CloudFrontCollector, dist: dict[str, Any]) -> Verdict | None:
    findings = []
    for origin in origins(dist):
        domain = str(origin.get("DomainName", ""))
        if S3_WEBSITE.search(domain):
            findings.append({"origin": origin.get("Id"), "kind": "s3-website", "protected": False})
        elif S3_REST.search(domain) or origin.get("S3OriginConfig") is not None:
            oai = (origin.get("S3OriginConfig") or {}).get("OriginAccessIdentity")
            oac = origin.get("OriginAccessControlId")
            findings.append(
                {
                    "origin": origin.get("Id"),
                    "kind": "s3",
                    "oai": oai or None,
                    "oac": oac or None,
                    "protected": bool(oai or oac),
                }
            )
    if not findings:
        return None
    bad = [f"{f['origin']} ({f['kind']})" for f in findings if not f["protected"]]
    details = {"s3_origins": findings}
    if bad:
        return False, "S3 origins without OAI/OAC: " + ", ".join(bad) + ".", details
    return True, "Every S3 origin uses OAI or OAC.", details


class S3OriginOaiOacDisabled(Check):
    id = "CF-06"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = each_distribution(ctx, ctx.result(), verdict)
        if not result.resources and not result.errors:
            result.note("No distributions with S3 origins.")
        return result
