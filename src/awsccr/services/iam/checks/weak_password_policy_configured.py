"""IAM-07: Weak password policy Configured.

Requirement from the tracker remark (row 41, see D-010): 14 characters
minimum, upper and lower case, numbers, symbols, 90-day rotation.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.iam.collector import IamCollector

DEFAULT_REQUIREMENT: dict[str, Any] = {
    "minimum_length": 14,
    "require_uppercase": True,
    "require_lowercase": True,
    "require_numbers": True,
    "require_symbols": True,
    "max_password_age_days": 90,
}


def weaknesses(policy: dict[str, Any], req: dict[str, Any]) -> list[str]:
    out: list[str] = []
    if int(policy.get("MinimumPasswordLength", 0)) < int(req["minimum_length"]):
        out.append(
            f"minimum length {policy.get('MinimumPasswordLength', 0)} < {req['minimum_length']}"
        )
    for key, field in (
        ("require_uppercase", "RequireUppercaseCharacters"),
        ("require_lowercase", "RequireLowercaseCharacters"),
        ("require_numbers", "RequireNumbers"),
        ("require_symbols", "RequireSymbols"),
    ):
        if req.get(key) and not policy.get(field):
            out.append(f"{field} not set")
    max_age = req.get("max_password_age_days")
    if max_age:
        age = policy.get("MaxPasswordAge")
        if not policy.get("ExpirePasswords") or not age or int(age) > int(max_age):
            out.append(f"password expiry {age or 'not set'} (requirement <= {max_age} days)")
    return out


class WeakPasswordPolicyConfigured(Check):
    id = "IAM-07"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        req = {**DEFAULT_REQUIREMENT, **(ctx.threshold("password_policy", {}) or {})}
        policy = ctx.collector(IamCollector).password_policy()
        problems = (
            ["no account password policy is set"] if policy is None else weaknesses(policy, req)
        )
        result.add(
            ctx.resource(
                "iam-password-policy",
                name="Account password policy",
                id=f"{ctx.account_id}:password-policy",
                compliant=not problems,
                reason=(
                    "Weak password policy: " + "; ".join(problems) + "."
                    if problems
                    else "Password policy meets the requirement."
                ),
                details={"policy": policy, "requirement": req, "weaknesses": problems},
            )
        )
        return result
