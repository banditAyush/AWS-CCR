"""KMS-02: CMK Exposed.

The key policy allows Principal "*" without a condition; principals in other
accounts are recorded (and flagged) as cross-account exposure (D-048).
"""

from __future__ import annotations

import json
from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.kms.collector import KmsCollector
from awsccr.services.kms.common import Verdict, customer_keys, each_key
from awsccr.services.vpc.checks.vpc_endpoint_exposed import findings


class CmkExposed(Check):
    id = "KMS-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(kms: KmsCollector, key: dict[str, Any]) -> Verdict:
            try:
                doc = json.loads(kms.key_policy(str(key["KeyId"])))
            except ValueError:
                doc = None
            public, foreign = findings(doc, ctx.account_id)
            details = {"public_unconditional_statements": public, "foreign_accounts": foreign}
            parts = []
            if public:
                parts.append(f"allows Principal * without conditions ({', '.join(public)})")
            if foreign:
                parts.append(f"grants other accounts: {', '.join(foreign)}")
            if parts:
                return False, "Key policy " + "; ".join(parts) + ".", details
            return True, "Key policy limits access to this account.", details

        return each_key(ctx, ctx.result(), customer_keys(ctx), evaluate)
