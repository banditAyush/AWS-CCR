"""Exposure in a resource-based policy (owner: VPC-06; reused by KMS-02, SQS-02, SES-02,
ECR-01, CW-04 and SNS-03).

A statement is exposed when it allows Principal "*" without any condition; principals
in other accounts are reported as cross-account access (D-053).
"""

from __future__ import annotations

from typing import Any

from awsccr.shared.iam_policy import as_list, principal_account, statements
from awsccr.shared.s3 import is_public_principal


def findings(doc: Any, own_account: str) -> tuple[list[str], list[str]]:
    """(unconditional public statements, foreign accounts) in a resource policy."""
    public: list[str] = []
    foreign: set[str] = set()
    for i, stmt in enumerate(statements(doc)):
        if stmt.get("Effect") != "Allow":
            continue
        principal = stmt.get("Principal")
        if is_public_principal(principal) and not stmt.get("Condition"):
            public.append(str(stmt.get("Sid") or f"statement {i}"))
        aws = as_list(principal.get("AWS")) if isinstance(principal, dict) else []
        for p in aws:
            acct = principal_account(str(p))
            if acct and acct not in ("*", own_account):
                foreign.add(acct)
    return public, sorted(foreign)
