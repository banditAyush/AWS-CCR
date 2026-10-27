"""ECR-01: ECR Repository Exposed.

The repository policy allows Principal "*" without a condition, or (remark)
grants principals in other accounts.
"""

from __future__ import annotations

import json
from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ecr.collector import EcrCollector
from awsccr.services.ecr.common import Verdict, each_repository
from awsccr.shared.resource_policy import findings


class EcrRepositoryExposed(Check):
    id = "ECR-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        ecr = ctx.collector(EcrCollector)

        def evaluate(repo: dict[str, Any]) -> Verdict:
            text = ecr.repository_policy(str(repo["repositoryName"]))
            if not text:
                return (
                    True,
                    "No repository policy; access limited to this account.",
                    {"has_policy": False},
                )
            try:
                doc = json.loads(text)
            except ValueError:
                doc = None
            public, foreign = findings(doc, ctx.account_id)
            details = {
                "has_policy": True,
                "public_unconditional_statements": public,
                "foreign_accounts": foreign,
            }
            parts = []
            if public:
                parts.append(f"allows Principal * without conditions ({', '.join(public)})")
            if foreign:
                parts.append(f"grants other accounts: {', '.join(foreign)}")
            if parts:
                return False, "Repository policy " + "; ".join(parts) + ".", details
            return True, "Repository policy limits access to this account.", details

        return each_repository(ctx, ctx.result(), evaluate)
