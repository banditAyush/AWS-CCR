"""LAMBDA-07: Lambda cross account access (partial).

Vulnerable when the resource policy grants an AWS principal in another account,
or a service principal whose aws:SourceAccount condition names another account.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.lambda_.collector import LambdaCollector
from awsccr.services.lambda_.common import Verdict, evaluate_functions, policy_document
from awsccr.shared.iam_policy import as_list, principal_account, statements


def foreign_accounts(doc: dict[str, Any] | None, own: str) -> list[str]:
    found: set[str] = set()
    for stmt in statements(doc):
        if stmt.get("Effect") != "Allow":
            continue
        principal = stmt.get("Principal")
        if isinstance(principal, dict):
            aws = as_list(principal.get("AWS"))
        else:  # a bare account ID or ARN string
            aws = [principal] if isinstance(principal, str) and principal != "*" else []
        for p in aws:
            acct = principal_account(str(p))
            if acct and acct not in ("*", own):
                found.add(acct)
        for block in (stmt.get("Condition") or {}).values():
            if isinstance(block, dict):
                for key, value in block.items():
                    if key.lower() == "aws:sourceaccount":
                        found.update(str(v) for v in as_list(value) if str(v) != own)
    return sorted(found)


class LambdaCrossAccountAccess(Check):
    id = "LAMBDA-07"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(lam: LambdaCollector, fn: dict[str, Any]) -> Verdict:
            accounts = foreign_accounts(policy_document(lam, fn["FunctionName"]), ctx.account_id)
            details = {"foreign_accounts": accounts}
            if accounts:
                return (
                    False,
                    f"Resource policy grants other accounts: {', '.join(accounts)}.",
                    details,
                )
            return True, "No cross-account principals in the resource policy.", details

        result = evaluate_functions(ctx, ctx.result(), evaluate)
        result.note("Review the principal section of each resource policy (remark).")
        return result
