"""SES-02: Exposed SES Identities.

A sending authorization policy that allows Principal "*" without a condition,
or names principals in another account, lets others send as the identity.
"""

from __future__ import annotations

import json
from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ses.common import Verdict, each_identity
from awsccr.shared.resource_policy import findings


class ExposedSesIdentities(Check):
    id = "SES-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(identity: dict[str, Any]) -> Verdict:
            policies = identity.get("Policies") or {}
            public: list[str] = []
            foreign: set[str] = set()
            for name, text in sorted(policies.items()):
                try:
                    doc = json.loads(str(text))
                except ValueError:
                    doc = None
                pub, acc = findings(doc, ctx.account_id)
                public.extend(f"{name}/{sid}" for sid in pub)
                foreign.update(acc)
            details = {
                "policies": sorted(policies),
                "public_unconditional_statements": public,
                "foreign_accounts": sorted(foreign),
            }
            if not policies:
                return True, "No sending authorization policies.", details
            parts = []
            if public:
                parts.append(f"allow Principal * without conditions ({', '.join(public)})")
            if foreign:
                parts.append(f"grant other accounts: {', '.join(sorted(foreign))}")
            if parts:
                return False, "Sending authorization policies " + "; ".join(parts) + ".", details
            return True, "Sending authorization policies limit senders to this account.", details

        return each_identity(ctx, evaluate)
