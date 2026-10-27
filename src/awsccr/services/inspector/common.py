"""Helpers shared by the Inspector checks."""

from __future__ import annotations

from typing import Any

# Scan types whose state is reported per account; the first three are the
# core scans this review expects (EC2, ECR, Lambda standard).
CORE_SCANS = {"ec2": "EC2", "ecr": "ECR", "lambda": "Lambda"}
OPTIONAL_SCANS = {"lambdaCode": "Lambda code", "codeRepository": "Code repository"}


def state(status: dict[str, Any]) -> str:
    return str((status.get("state") or {}).get("status") or "DISABLED")


def scan_states(status: dict[str, Any]) -> dict[str, str]:
    resource_state = status.get("resourceState") or {}
    return {
        key: str((resource_state.get(key) or {}).get("status") or "DISABLED")
        for key in [*CORE_SCANS, *OPTIONAL_SCANS]
    }


def account_name(ctx_region: str) -> str:
    return f"Amazon Inspector ({ctx_region})"
