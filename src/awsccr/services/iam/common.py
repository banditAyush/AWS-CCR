"""Helpers shared by IAM checks."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import CheckContext
from awsccr.core.clock import age_days, parse_timestamp
from awsccr.core.models import CheckError, CheckResult

DEFAULTS: dict[str, Any] = {
    "access_key_max_age_days": 90,
    "ssh_key_max_age_days": 90,
    "unused_credentials_days": 90,
    "root_usage_days": 90,
    "max_admin_identities": 1,
}


def threshold(ctx: CheckContext, name: str) -> Any:
    return ctx.threshold(name, DEFAULTS[name])


def mask_key_id(key_id: str) -> str:
    """Access key IDs are identifiers, not secrets, but output keeps only the last 4 (D-032)."""
    return f"****{key_id[-4:]}" if len(key_id) > 4 else "****"


def missing_data(ctx: CheckContext, result: CheckResult, message: str) -> None:
    """Record data the check needs but did not get, so the result reads as ERROR."""
    result.errors.append(
        CheckError(
            error_type="MissingData",
            message=message,
            account_id=ctx.account_id,
            region=ctx.region,
            service="iam",
        )
    )


def is_true(value: str | None) -> bool:
    return str(value).strip().lower() == "true"


def unused_summary(last_used: str | None, created: Any) -> str:
    """'last used <date>' or, for never-used credentials, how long they have existed."""
    if parse_timestamp(last_used) is not None:
        return f"last used {last_used_summary(last_used)}"
    days = age_days(created)
    return "never used" + (f"; created {int(days)} days ago" if days is not None else "")


def last_used_summary(value: str | None) -> str:
    ts = parse_timestamp(value)
    if ts is None:
        return "never" if value in (None, "", "N/A", "no_information") else str(value)
    days = age_days(ts)
    return f"{ts.date().isoformat()} ({int(days or 0)} days ago)"
