"""WAF-03: WAFv2 is not in use (WAF Classic web ACLs still present).

Every WAF Classic web ACL is vulnerable: Classic is end of life and its rules
should be migrated to WAFv2. Regional tasks read ``waf-regional`` and list the
ALBs and API Gateway stages each ACL protects; the global pass reads ``waf``
and matches CloudFront distributions by their Classic ``WebACLId``. Resources
with no WAF at all are WAF-01's concern (D-072).
"""

from __future__ import annotations

from typing import Any, ClassVar

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.cf.collector import CloudFrontCollector
from awsccr.services.waf.collector import (
    WafClassicGlobalCollector,
    WafClassicRegionalCollector,
)


class Wafv2IsNotInUse(Check):
    id = "WAF-03"
    global_pass: ClassVar[bool] = True

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        if ctx.region is None:
            acls = ctx.collector(WafClassicGlobalCollector).web_acls()
            protected = _distributions_by_acl(ctx, result, acls) if acls else {}
            rtype, where = "waf-classic-web-acl-global", "global (CloudFront) scope"
        else:
            regional = ctx.collector(WafClassicRegionalCollector)
            acls = regional.web_acls()
            protected = {}
            for acl in acls:
                acl_id = str(acl["WebACLId"])
                try:
                    protected[acl_id] = regional.resources_for_acl(acl_id)
                except AwsCallError as exc:
                    ctx.record_error(result, exc)
            rtype, where = "waf-classic-web-acl", "this region"
        if not acls:
            result.note(
                f"No WAF Classic web ACLs in {where}. Resources with no WAF at all are "
                "reported by WAF-01."
            )
        for acl in acls:
            acl_id = str(acl["WebACLId"])
            attached = protected.get(acl_id)
            if attached is None:
                reason = "WAF Classic web ACL in use; associations could not be read."
            elif attached:
                reason = (
                    f"WAF Classic web ACL protects {len(attached)} resource(s); migrate to WAFv2."
                )
            else:
                reason = "WAF Classic web ACL with no associated resources; migrate or delete."
            result.add(
                ctx.resource(
                    rtype,
                    name=f"{acl.get('Name') or acl_id} ({acl_id})",
                    id=acl_id,
                    compliant=False,
                    reason=reason,
                    details={"protected_resources": attached},
                )
            )
        return result


def _distributions_by_acl(
    ctx: CheckContext, result: CheckResult, acls: list[dict[str, Any]]
) -> dict[str, list[str]]:
    """Classic ACL ID -> CloudFront distribution ARNs (v2 ACLs are ARNs, Classic are bare IDs).

    Empty when the distributions cannot be read, so every ACL reads as unknown.
    """
    out: dict[str, list[str]] = {str(a["WebACLId"]): [] for a in acls}
    try:
        dists: list[dict[str, Any]] = ctx.collector(CloudFrontCollector).distributions()
    except AwsCallError as exc:
        ctx.record_error(result, exc)
        return {}
    for dist in dists:
        acl = str(dist.get("WebACLId") or "")
        if acl and not acl.startswith("arn:"):
            out.setdefault(acl, []).append(str(dist.get("ARN", dist.get("Id"))))
    return out
