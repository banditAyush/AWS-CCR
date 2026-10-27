"""LAMBDA-01: Function URL in use.

Any function URL is a finding; the auth type selects the rating row
(NONE: public, IAM: informational).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.lambda_.collector import LambdaCollector
from awsccr.services.lambda_.common import Verdict, evaluate_functions

NONE_AUTH = "Auth type is set to 'none'"
IAM_AUTH = "Function URL using IAM auth type "


def verdict(lam: LambdaCollector, fn: dict[str, Any]) -> Verdict:
    urls = lam.url_configs(fn["FunctionName"])
    auth = sorted({str(u.get("AuthType")) for u in urls})
    details: dict[str, Any] = {
        "function_urls": [
            {
                "url": u.get("FunctionUrl"),
                "auth_type": u.get("AuthType"),
                "cors_origins": (u.get("Cors") or {}).get("AllowOrigins"),
            }
            for u in urls
        ],
    }
    if not urls:
        return True, "No function URL.", details
    details["rating_condition"] = NONE_AUTH if "NONE" in auth else IAM_AUTH
    if "NONE" in auth:
        return False, "Function URL with auth type NONE (public, unauthenticated).", details
    return False, "Function URL in use (IAM auth).", details


class FunctionUrlInUse(Check):
    id = "LAMBDA-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        return evaluate_functions(ctx, ctx.result(), verdict)
