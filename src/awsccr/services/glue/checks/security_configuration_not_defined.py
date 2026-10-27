"""GLUE-02: Security Configuration Not Defined.

Per job and crawler: vulnerable when no security configuration is attached, the
named one does not exist, or it leaves any of S3, CloudWatch Logs or job
bookmark encryption disabled (the three settings the remark names).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.glue.collector import GlueCollector


def disabled_parts(config: dict[str, Any]) -> list[str]:
    enc = config.get("EncryptionConfiguration") or {}
    s3 = enc.get("S3Encryption") or []
    parts = []
    if not s3 or any(str(s.get("S3EncryptionMode") or "DISABLED") == "DISABLED" for s in s3):
        parts.append("S3")
    cw = enc.get("CloudWatchEncryption") or {}
    if str(cw.get("CloudWatchEncryptionMode") or "DISABLED") == "DISABLED":
        parts.append("CloudWatch Logs")
    jb = enc.get("JobBookmarksEncryption") or {}
    if str(jb.get("JobBookmarksEncryptionMode") or "DISABLED") == "DISABLED":
        parts.append("job bookmarks")
    return parts


class SecurityConfigurationNotDefined(Check):
    id = "GLUE-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        glue = ctx.collector(GlueCollector)
        jobs = glue.jobs()
        crawlers = glue.crawlers()
        if not jobs and not crawlers:
            result.note("No Glue jobs or crawlers in this region.")
            return result
        configs = {str(c["Name"]): c for c in glue.security_configurations()}
        items = [("glue-job", "job", j, j.get("SecurityConfiguration")) for j in jobs] + [
            ("glue-crawler", "crawler", c, c.get("CrawlerSecurityConfiguration")) for c in crawlers
        ]
        for rtype, arn_kind, item, sc_name in items:
            name = str(item["Name"])
            details: dict[str, Any] = {"security_configuration": sc_name}
            if not sc_name:
                compliant, reason = False, "No security configuration is attached."
            elif sc_name not in configs:
                compliant = False
                reason = f"Security configuration '{sc_name}' does not exist."
            else:
                off = disabled_parts(configs[sc_name])
                details["encryption_disabled"] = off
                compliant = not off
                reason = (
                    f"Security configuration '{sc_name}' leaves {', '.join(off)} "
                    "encryption disabled."
                    if off
                    else f"Security configuration '{sc_name}' encrypts S3, logs and bookmarks."
                )
            result.add(
                ctx.resource(
                    rtype,
                    name=f"{name} ({arn_kind})",
                    id=name,
                    arn=ctx.arn("glue", f"{arn_kind}/{name}"),
                    compliant=compliant,
                    reason=reason,
                    details=details,
                )
            )
        return result
